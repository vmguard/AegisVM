#pragma once
#include "rvm_isa.hpp"

#include <cstddef>
#include <cstdint>

namespace rvm {

inline bool rvm_virtualized_substitute_pair(uint8_t logical, uint8_t dst, uint8_t src, unsigned bits, uint8_t& out) noexcept {
    if (dst != src) return false;
    switch (logical) {
    case RVM_XOR: out = RVM_SUB; return true;
    case RVM_SUB: out = RVM_XOR; return true;
    case RVM_TEST:
        if (bits != 64) return false;
        out = RVM_AND;
        return true;
    case RVM_AND:
        if (bits != 64) return false;
        out = RVM_TEST;
        return true;
    default: return false;
    }
}

// cmp r, 0 subtracts zero
inline bool rvm_virtualized_substitute_cmp_zero(uint8_t logical, int64_t imm, uint8_t& out) noexcept {
    if (logical != RVM_CMP || imm != 0) return false;
    out = RVM_TEST;
    return true;
}

// 64 bit mov dst, src is lea dst, [src + 0]
inline bool rvm_virtualized_substitute_mov_rr(uint8_t logical, unsigned bits, uint8_t& out) noexcept {
    if (logical != RVM_MOV_RR || bits != 64) return false;
    out = RVM_LEA;
    return true;
}

// nop is mov r0, r0, same value!
inline bool rvm_virtualized_substitute_nop(uint8_t logical, uint8_t& out) noexcept {
    if (logical != RVM_NOP) return false;
    out = RVM_MOV_RR;
    return true;
}

inline uint64_t rvm_virtualized_mix(uint64_t seed, uint32_t rva, uint32_t salt) noexcept {
    uint64_t x = seed ^ (static_cast<uint64_t>(rva) * 0x9E3779B97F4A7C15ULL) ^ (static_cast<uint64_t>(salt) * 0xD1B54A32D192ED03ULL);
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

inline bool rvm_virtualized_sample(uint64_t seed, uint32_t rva, uint32_t salt) noexcept {
    return (rvm_virtualized_mix(seed, rva, salt) & 1u) != 0u;
}

inline constexpr std::size_t kRvmMbaMaxExtraRecords = 24;
inline constexpr unsigned kRvmMbaAutoTargetPercent = 50;

inline std::size_t rvm_mba_auto_allowance(std::size_t region_insns, unsigned target_percent = kRvmMbaAutoTargetPercent) noexcept {
    const std::size_t target = region_insns * target_percent / 100u;
    return target / kRvmMbaMaxExtraRecords;
}

}  // namespace rvm
