#pragma once
#include "rvm_isa.hpp"

#include <cstdint>
#include <vector>

namespace rvm {

enum class RvmMbaKind : uint8_t { Add = 0, Sub, Xor, And, Or };

struct RvmMbaStep {
    uint8_t op;
    uint8_t dst;
    uint8_t src;
    uint8_t flags;
    int32_t imm;
    int32_t imm_hi;
};

inline bool rvm_mba_kind(uint8_t logical_opcode, RvmMbaKind& out) noexcept {
    switch (logical_opcode) {
    case RVM_ADD: out = RvmMbaKind::Add; return true;
    case RVM_SUB: out = RvmMbaKind::Sub; return true;
    case RVM_XOR: out = RvmMbaKind::Xor; return true;
    case RVM_AND: out = RvmMbaKind::And; return true;
    case RVM_OR: out = RvmMbaKind::Or; return true;
    default: return false;
    }
}


inline uint64_t rvm_mba_value(RvmMbaKind kind, uint64_t x, uint64_t y) noexcept {
    switch (kind) {
    case RvmMbaKind::Add: return (x ^ y) + 2ull * (x & y);
    case RvmMbaKind::Sub: return (x ^ y) - 2ull * (~x & y);
    case RvmMbaKind::Xor: return (x | y) - (x & y);
    case RvmMbaKind::And: return (x | y) - (x ^ y);
    case RvmMbaKind::Or: return (x ^ y) + (x & y);
    }
    return 0;
}

inline unsigned rvm_mba_pick_scratch(uint8_t dst, uint8_t src, uint8_t* out, unsigned want) noexcept {
    unsigned n = 0;
    for (uint8_t r = 0; r < RVM_REG_COUNT && n < want; ++r) {
        if (r == 4 || r == 5 || r == dst || r == src) continue;
        out[n++] = r;
    }
    return n;
}

// t3 is the accumulator, t0 is disposable; caller saves and restores them
inline void rvm_mba_emit_body(RvmMbaKind kind, uint8_t dst, uint8_t src, const uint8_t* t, std::vector<RvmMbaStep>& out) {
    auto emit = [&](uint8_t op, uint8_t d, uint8_t s) { out.push_back(RvmMbaStep{op, d, s, 0, 0, 0}); };
    emit(RVM_MOV_RR, t[3], dst);
    switch (kind) {
    case RvmMbaKind::Xor:
        emit(RVM_OR, t[3], src);
        emit(RVM_MOV_RR, t[0], dst);
        emit(RVM_AND, t[0], src);
        emit(RVM_SUB, t[3], t[0]);
        break;
    case RvmMbaKind::And:
        emit(RVM_OR, t[3], src);
        emit(RVM_MOV_RR, t[0], dst);
        emit(RVM_XOR, t[0], src);
        emit(RVM_SUB, t[3], t[0]);
        break;
    case RvmMbaKind::Or:
        emit(RVM_XOR, t[3], src);
        emit(RVM_MOV_RR, t[0], dst);
        emit(RVM_AND, t[0], src);
        emit(RVM_ADD, t[3], t[0]);
        break;
    case RvmMbaKind::Add:
        emit(RVM_XOR, t[3], src);
        emit(RVM_MOV_RR, t[0], dst);
        emit(RVM_AND, t[0], src);
        emit(RVM_ADD, t[0], t[0]);
        emit(RVM_ADD, t[3], t[0]);
        break;
    case RvmMbaKind::Sub:
        emit(RVM_XOR, t[3], src);
        emit(RVM_MOV_RR, t[0], dst);
        emit(RVM_NOT, t[0], 0);
        emit(RVM_AND, t[0], src);
        emit(RVM_ADD, t[0], t[0]);
        emit(RVM_SUB, t[3], t[0]);
        break;
    }
    emit(RVM_MOV_RR, dst, t[3]);
}

// run the original op on scratch copies first so flags match x86 exactly
inline bool rvm_mba_sequence(uint8_t logical_opcode, uint8_t dst, uint8_t src, std::vector<RvmMbaStep>& out) noexcept {
    RvmMbaKind kind{};
    if (!rvm_mba_kind(logical_opcode, kind)) return false;
    if (dst >= RVM_REG_COUNT || src >= RVM_REG_COUNT) return false;

    uint8_t t[4] = {0, 0, 0, 0};
    if (rvm_mba_pick_scratch(dst, src, t, 4) < 4) return false;

    out.clear();
    auto emit = [&](uint8_t op, uint8_t d, uint8_t s) { out.push_back(RvmMbaStep{op, d, s, 0, 0, 0}); };
    for (unsigned i = 0; i < 4; ++i) emit(RVM_PUSH, t[i], t[i]);
    emit(RVM_MOV_RR, t[0], dst);
    emit(RVM_MOV_RR, t[1], src);
    emit(logical_opcode, t[0], t[1]);
    emit(RVM_MOV_RF, t[2], 0);
    rvm_mba_emit_body(kind, dst, src, t, out);
    emit(RVM_MOV_FR, 0, t[2]);
    for (int i = 3; i >= 0; --i) emit(RVM_POP, t[i], 0);
    return true;
}

inline bool rvm_mba_sequence_imm(uint8_t logical_opcode, uint8_t dst, int64_t imm, std::vector<RvmMbaStep>& out) noexcept {
    RvmMbaKind kind{};
    if (!rvm_mba_kind(logical_opcode, kind)) return false;
    if (dst >= RVM_REG_COUNT) return false;
    if (imm < INT32_MIN || imm > INT32_MAX) return false;

    uint8_t t[5] = {0, 0, 0, 0, 0};
    if (rvm_mba_pick_scratch(dst, 0xFF, t, 5) < 5) return false;
    const uint8_t k = t[4];

    out.clear();
    auto emit = [&](uint8_t op, uint8_t d, uint8_t s) { out.push_back(RvmMbaStep{op, d, s, 0, 0, 0}); };
    for (unsigned i = 0; i < 4; ++i) emit(RVM_PUSH, t[i], t[i]);
    emit(RVM_PUSH, k, k);
    out.push_back(RvmMbaStep{RVM_MOV_RI, k, 0, RVM_F_IMM32, static_cast<int32_t>(imm), 0});
    emit(RVM_MOV_RR, t[0], dst);
    emit(RVM_MOV_RR, t[1], k);
    emit(logical_opcode, t[0], t[1]);
    emit(RVM_MOV_RF, t[2], 0);
    rvm_mba_emit_body(kind, dst, k, t, out);
    emit(RVM_MOV_FR, 0, t[2]);
    emit(RVM_POP, k, 0);
    for (int i = 3; i >= 0; --i) emit(RVM_POP, t[i], 0);
    return true;
}

// result is correct, flags are whatever the original left
inline bool rvm_mba_sequence_dead(uint8_t logical_opcode, uint8_t dst, uint8_t src, std::vector<RvmMbaStep>& out, unsigned depth) noexcept {
    RvmMbaKind kind{};
    if (!rvm_mba_kind(logical_opcode, kind)) return false;
    if (dst >= RVM_REG_COUNT || src >= RVM_REG_COUNT) return false;
    if (depth != 2 && depth != 3) return false;

    uint8_t scratch[2] = {0, 0};
    if (rvm_mba_pick_scratch(dst, src, scratch, 2) < 2) return false;
    const uint8_t acc = scratch[0];
    const uint8_t tmp = scratch[1];

    out.clear();
    auto emit = [&](uint8_t op, uint8_t d, uint8_t s) { out.push_back(RvmMbaStep{op, d, s, 0, 0, 0}); };
    emit(RVM_PUSH, acc, acc);
    emit(RVM_PUSH, tmp, tmp);
    uint8_t t[4] = {tmp, tmp, tmp, acc};
    if (depth == 3) {
        emit(RVM_MOV_RR, acc, dst);
        emit(RVM_INC, acc, 0);
        emit(RVM_MUL, acc, dst);
        out.push_back(RvmMbaStep{RVM_AND, acc, 0, RVM_F_IMM32, 1, 0});
        emit(RVM_ADD, dst, acc);
        rvm_mba_emit_body(kind, dst, src, t, out);
    } else {
        rvm_mba_emit_body(kind, dst, src, t, out);
        emit(RVM_MOV_RR, tmp, dst);
        emit(RVM_INC, tmp, 0);
        emit(RVM_MUL, tmp, dst);
        out.push_back(RvmMbaStep{RVM_AND, tmp, 0, RVM_F_IMM32, 1, 0});
        emit(RVM_ADD, dst, tmp);
    }
    emit(RVM_POP, tmp, 0);
    emit(RVM_POP, acc, 0);
    return true;
}

inline bool rvm_mba_sequence_imm_dead(uint8_t logical_opcode, uint8_t dst, int64_t imm, std::vector<RvmMbaStep>& out, unsigned depth) noexcept {
    RvmMbaKind kind{};
    if (!rvm_mba_kind(logical_opcode, kind)) return false;
    if (dst >= RVM_REG_COUNT) return false;
    if (imm < INT32_MIN || imm > INT32_MAX) return false;
    if (depth != 2 && depth != 3) return false;

    uint8_t scratch[2] = {0, 0};
    if (rvm_mba_pick_scratch(dst, 0xFF, scratch, 2) < 2) return false;
    const uint8_t acc = scratch[0];
    const uint8_t k = scratch[1];

    out.clear();
    auto emit = [&](uint8_t op, uint8_t d, uint8_t s) { out.push_back(RvmMbaStep{op, d, s, 0, 0, 0}); };
    emit(RVM_PUSH, acc, acc);
    emit(RVM_PUSH, k, k);
    if (depth == 3) {
        emit(RVM_MOV_RR, k, dst);
        emit(RVM_INC, k, 0);
        emit(RVM_MUL, k, dst);
        out.push_back(RvmMbaStep{RVM_AND, k, 0, RVM_F_IMM32, 1, 0});
        emit(RVM_ADD, dst, k);
        out.push_back(RvmMbaStep{RVM_MOV_RI, k, 0, RVM_F_IMM32, static_cast<int32_t>(imm), 0});
        uint8_t t[4] = {dst, dst, dst, acc};
        rvm_mba_emit_body(kind, dst, k, t, out);
    } else {
        out.push_back(RvmMbaStep{RVM_MOV_RI, k, 0, RVM_F_IMM32, static_cast<int32_t>(imm), 0});
        uint8_t t[4] = {dst, dst, dst, acc};
        rvm_mba_emit_body(kind, dst, k, t, out);
        emit(RVM_MOV_RR, k, dst);
        emit(RVM_INC, k, 0);
        emit(RVM_MUL, k, dst);
        out.push_back(RvmMbaStep{RVM_AND, k, 0, RVM_F_IMM32, 1, 0});
        emit(RVM_ADD, dst, k);
    }
    emit(RVM_POP, k, 0);
    emit(RVM_POP, acc, 0);
    return true;
}

}  // namespace rvm
