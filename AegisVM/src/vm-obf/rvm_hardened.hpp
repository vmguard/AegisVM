#pragma once
#include "rvm_runtime.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(RVM_TRACE)
#include <cstdio>
#define RVM_TRACE_INSN(ctx, insn, logical)                                  \
    (std::fprintf(stderr, "rvm: vip=%zu op=%u\n", (ctx)->vip,                \
                  static_cast<unsigned>(logical)))
#else
#define RVM_TRACE_INSN(ctx, insn, logical) ((void)0)
#endif

namespace rvm {

using RvmHandler = void (*)(RvmContext&, const RvmInstruction&);

// Splitmix style mix used by the guards. keyed soon?
inline std::uint64_t rvm_harden_mix(std::uint64_t value) noexcept {
    value ^= value >> 30;
    value *= 0xBF58476D1CE4E5B9ULL;
    value ^= value >> 27;
    value *= 0x94D049BB133111EBULL;
    value ^= value >> 31;
    return value;
}

inline bool rvm_opaque_branch(std::uint64_t seed) noexcept {
    std::uint64_t x = seed ^ (seed >> 17);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return (x & 1ULL) != 0ULL;
}

#if defined(_MSC_VER)
#define RVM_NOINLINE __declspec(noinline)
#else
#define RVM_NOINLINE __attribute__((noinline))
#endif

inline volatile bool rvm_dead_slot_forced = false;

// Always false predicates, written so a solver has to unwind them
RVM_NOINLINE inline bool rvm_dead_slot_guard(std::uint64_t seed,
                                             unsigned slot) noexcept {
    if (rvm_dead_slot_forced) return true;
    const std::uint64_t x =
        seed ^ (static_cast<std::uint64_t>(slot) + 1ULL) * 0x9E3779B97F4A7C15ULL;
    switch (slot & 3u) {
    case 0:
        // the product of two consecutive integers is even
        return ((x * (x + 1ULL)) & 1ULL) != 0ULL;
    case 1:
        // a square is 0 or 1 mod 4, never 3
        return ((x * x) % 4ULL) == 3ULL;
    case 2:
        // x^2 = x (mod 2)
        return ((x * x) & 1ULL) != (x & 1ULL);
    default:
        // a remainder is below its divisor, and x | 1 is never zero
        return (x % (x | 1ULL)) >= (x | 1ULL);
    }
}

// Decoy runs only for opcodes that no handler claims: guarded dead slots
inline constexpr unsigned RVM_DEAD_SLOT_FIRST = RVM_MAX;
inline constexpr unsigned RVM_DEAD_SLOT_LAST = 255;
inline constexpr unsigned RVM_GUARDED_DEAD_STRIDE = 8;
inline constexpr unsigned RVM_GUARDED_DEAD_LAST = 246;

inline constexpr bool rvm_dead_slot_guarded(unsigned slot) noexcept {
    return slot >= RVM_DEAD_SLOT_FIRST && slot <= RVM_GUARDED_DEAD_LAST &&
           ((slot - RVM_DEAD_SLOT_FIRST) % RVM_GUARDED_DEAD_STRIDE) == 0u;
}

inline constexpr unsigned rvm_guarded_dead_slot(unsigned index) noexcept {
    return RVM_DEAD_SLOT_FIRST + index * RVM_GUARDED_DEAD_STRIDE;
}

inline constexpr unsigned rvm_guarded_dead_slot_count() noexcept {
    unsigned count = 0;
    for (unsigned slot = RVM_DEAD_SLOT_FIRST; slot <= RVM_DEAD_SLOT_LAST; ++slot)
        if (rvm_dead_slot_guarded(slot)) ++count;
    return count;
}

inline constexpr unsigned RVM_GUARDED_DEAD_SLOTS = rvm_guarded_dead_slot_count();

static_assert(RVM_GUARDED_DEAD_SLOTS == 24, "24 of the 194 dead slots are guarded");
static_assert(RVM_DEAD_SLOT_FIRST == RVM_MAX,
              "the dead slots begin at the first unassigned logical opcode");
static_assert(RVM_GUARDED_DEAD_SLOTS * 4 <=
                  RVM_DEAD_SLOT_LAST - RVM_DEAD_SLOT_FIRST + 1,
              "the guarded slots stay a fraction of the table");

template <unsigned N>
inline std::uint64_t rvm_dead_slot_decoy(RvmContext* ctx) noexcept {
    if constexpr ((N % 3) == 0) {
        const std::uint64_t dead_rng = rvm_prng_next(&ctx->entropy_seed);
        for (unsigned i = 0; i < 16; ++i)
            ctx->scratch[(i + (N)) & 0xF] ^= dead_rng + i;
        ctx->side_channel ^= dead_rng + static_cast<std::uint64_t>(N);
        if (ctx->vsp < RVM_VSTACK_SLOTS - 4)
            ctx->vstack[ctx->vsp + 1 + ((N)&1)] ^= dead_rng;
        return 0xDEAD0000DEAD0000ULL + (N);
    } else if constexpr ((N % 3) == 1) {
        ctx->side_channel ^= rvm_prng_next(&ctx->entropy_seed) ^
                             (static_cast<std::uint64_t>(N) * 0x9E3779B9ULL);
        ctx->scratch[(N)&0xF] = ctx->scratch[((N) + 1) & 0xF] ^ ctx->entropy_seed;
        return 0xDEAD0000DEAD0001ULL - (N);
    } else {
        const std::uint64_t dead_seed = ctx->entropy_seed;
        for (unsigned i = 0; i < 4; ++i)
            ctx->vstack[(ctx->vsp + i + (((N) >> 5) & 0xF)) & 0xFF] =
                dead_seed ^ (static_cast<std::uint64_t>(N) * 0x01000193ULL) ^ i;
        ctx->side_channel ^= dead_seed;
        return 0xDEAD0000DEAD0002ULL ^ (N);
    }
}

inline void rvm_dead_slot_dispatch(RvmContext* ctx, unsigned opcode) noexcept {
    switch (opcode % RVM_GUARDED_DEAD_SLOTS) {
    case 0:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 0>(ctx);   break;
    case 1:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 8>(ctx);   break;
    case 2:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 16>(ctx);  break;
    case 3:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 24>(ctx);  break;
    case 4:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 32>(ctx);  break;
    case 5:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 40>(ctx);  break;
    case 6:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 48>(ctx);  break;
    case 7:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 56>(ctx);  break;
    case 8:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 64>(ctx);  break;
    case 9:  (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 72>(ctx);  break;
    case 10: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 80>(ctx);  break;
    case 11: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 88>(ctx);  break;
    case 12: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 96>(ctx);  break;
    case 13: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 104>(ctx); break;
    case 14: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 112>(ctx); break;
    case 15: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 120>(ctx); break;
    case 16: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 128>(ctx); break;
    case 17: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 136>(ctx); break;
    case 18: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 144>(ctx); break;
    case 19: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 152>(ctx); break;
    case 20: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 160>(ctx); break;
    case 21: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 168>(ctx); break;
    case 22: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 176>(ctx); break;
    case 23: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 184>(ctx); break;
    }
}

// Every handler leaves a trace in the side channel and the decoy scratch
#define RVM_HARDEN_SIDE_EFFECT(ctx, result_val) do {                           \
    const std::uint64_t rvm_site = static_cast<std::uint64_t>(__LINE__) *        \
                                   0x9E3779B97F4A7C15ULL;                        \
    const std::uint64_t rvm_res = (result_val);                                  \
    (ctx)->side_channel ^= rvm_res;                                              \
    const std::uint64_t rvm_rng =                                                \
        rvm_prng_next(&(ctx)->entropy_seed) ^ rvm_site;                          \
    const unsigned rvm_base = static_cast<unsigned>((rvm_site >> 4) & 0xF);      \
    for (unsigned rvm_i = 0; rvm_i < 4; ++rvm_i) {                               \
        const unsigned rvm_slot = (rvm_i + rvm_base) & 0xF;                      \
        (ctx)->scratch[rvm_slot] ^= (rvm_res * (rvm_i | 1)) + rvm_rng;           \
    }                                                                            \
} while (0)

// Handlers
inline void rvm_h_nop(RvmContext& ctx, const RvmInstruction&) noexcept {
    RVM_HARDEN_SIDE_EFFECT(&ctx, 0);
}

inline void rvm_h_mov_rr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t value = rvm_apply_size_result(
        ctx.vreg[insn.dst], ctx.vreg[insn.src], insn.flags);
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_mov_ri(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t immediate = (insn.flags & RVM_F_IMM64) != 0
        ? insn_imm64(insn)
        : static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm32));
    const std::uint64_t value =
        rvm_apply_size_result(ctx.vreg[insn.dst], immediate, insn.flags);
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_add(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t b = ctx.vreg[insn.src];
    const std::uint64_t result = a + b;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_add_flags(&ctx, a, b, result);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_sub(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t b = ctx.vreg[insn.src];
    const std::uint64_t result = a - b;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_sub_flags(&ctx, a, b, result);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_and(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] & ctx.vreg[insn.src];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_logical_flags(&ctx, result);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_or(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] | ctx.vreg[insn.src];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_logical_flags(&ctx, result);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_xor(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] ^ ctx.vreg[insn.src];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_logical_flags(&ctx, result);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_shl(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const unsigned shift = static_cast<unsigned>(ctx.vreg[insn.src] & 63ULL);
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t result = a << shift;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_shift_flags(&ctx, result, shift == 0 ? 0 : (a >> (64u - shift)));
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_shr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const unsigned shift = static_cast<unsigned>(ctx.vreg[insn.src] & 63ULL);
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t result = a >> shift;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_shift_flags(&ctx, result, shift == 0 ? 0 : (a >> (shift - 1)));
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_cmp(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t b = ctx.vreg[insn.src];
    set_sub_flags(&ctx, a, b, a - b);
    RVM_HARDEN_SIDE_EFFECT(&ctx, a - b);
}

inline void rvm_h_test(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] & ctx.vreg[insn.src];
    set_logical_flags(&ctx, result);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

// The handlers the table covers, in the order the dense index below uses.
// Rotating this list per region is the intended work, which is why the loop sees an index.
inline constexpr RvmHandler kRvmHandlers[] = {
    &rvm_h_nop,  &rvm_h_mov_rr, &rvm_h_mov_ri, &rvm_h_add,
    &rvm_h_sub,  &rvm_h_and,    &rvm_h_or,     &rvm_h_xor,
    &rvm_h_shl,  &rvm_h_shr,    &rvm_h_cmp,    &rvm_h_test,
};
inline constexpr std::size_t kRvmHandlerCount =
    sizeof(kRvmHandlers) / sizeof(kRvmHandlers[0]);

static_assert(kRvmHandlerCount == 12, "the table covers twelve opcodes today");

// TODO: key this off a per-region seed once the rewriter publishes one, so the order differs per binary instead of being the same list everywhere
inline bool rvm_handler_index(std::uint8_t opcode, std::size_t& index) noexcept {
    switch (opcode) {
    case RVM_NOP:    index = 0;  return true;
    case RVM_MOV_RR: index = 1;  return true;
    case RVM_MOV_RI: index = 2;  return true;
    case RVM_ADD:    index = 3;  return true;
    case RVM_SUB:    index = 4;  return true;
    case RVM_AND:    index = 5;  return true;
    case RVM_OR:     index = 6;  return true;
    case RVM_XOR:    index = 7;  return true;
    case RVM_SHL:    index = 8;  return true;
    case RVM_SHR:    index = 9;  return true;
    case RVM_CMP:    index = 10; return true;
    case RVM_TEST:   index = 11; return true;
    default:         break;
    }
    return false;  // branches, push/pop, ret and halt stay in the loop: they move vip
}

// One record, decoded once per step. Returns false on a short read.
inline bool rvm_fetch_instruction(RvmContext* ctx, RvmInstruction& insn) noexcept {
    if (!ctx) return false;
    const std::size_t size = sizeof(RvmInstruction);
    if (ctx->vip + size > ctx->bc_size) return false;
    std::memcpy(&insn, ctx->bytecode + ctx->vip, size);
    ctx->vip += size;
    return true;
}

// Branch handling stays inline so the table can hold only pure register opcodes
inline bool rvm_harden_branch(RvmContext* ctx, const RvmInstruction& insn) noexcept {
    if (!ctx) return false;
    const bool zero = (ctx->vflags & RVM_VF_ZF) != 0;
    bool take = true;
    switch (insn.opcode) {
    case RVM_JMP:  take = true; break;
    case RVM_JZ:   take = zero; break;
    case RVM_JNZ:  take = !zero; break;
    case RVM_CALL: take = true; break;
    default: return false;
    }
    if (!take) return true;
    const std::int64_t target = static_cast<std::int64_t>(ctx->vip) + insn.imm32;
    const std::size_t size = sizeof(RvmInstruction);
    if (target < 0 || static_cast<std::uint64_t>(target) >= ctx->bc_size ||
        (static_cast<std::uint64_t>(target) % size) != 0) {
        rvm_set_fault(ctx, RvmFaultCode::ControlFlow);
        return false;
    }
    if (insn.opcode == RVM_CALL && !vm_push(ctx, ctx->vip)) return false;
    ctx->vip = static_cast<std::size_t>(target);
    return true;
}

// TODO: put opaque predicates between handler calls
// TODO: encode the register file at rest between steps
// TODO: compute the same values through mba forms
inline std::uint64_t rvm_harden_execute(RvmContext* ctx) {
    if (!rvm_validate(ctx)) {
        rvm_set_fault(ctx, RvmFaultCode::InvalidContext);
        return rvm_finish(ctx);
    }
    std::uint64_t steps = 0;
    std::uint64_t fuzz = ctx->entropy_seed;
    while (ctx->vip + sizeof(RvmInstruction) <= ctx->bc_size) {
        if (++steps > RVM_DEFAULT_STEP_BUDGET) {
            rvm_set_fault(ctx, RvmFaultCode::StepLimit);
            return rvm_finish(ctx);
        }
        RvmInstruction insn{};
        if (!rvm_fetch_instruction(ctx, insn)) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        if (insn.dst >= RVM_REG_COUNT || insn.src >= RVM_REG_COUNT) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        if (rvm_dead_slot_guarded(insn.opcode) ||
            rvm_dead_slot_guard(fuzz ^ ctx->vip, insn.opcode)) {
            rvm_dead_slot_dispatch(ctx, insn.opcode);
        }
        if (insn.opcode == RVM_HALT) return rvm_finish(ctx);
        if (insn.opcode == RVM_JMP || insn.opcode == RVM_JZ ||
            insn.opcode == RVM_JNZ || insn.opcode == RVM_CALL) {
            if (!rvm_harden_branch(ctx, insn)) return rvm_finish(ctx);
            continue;
        }
        if (insn.opcode == RVM_RET) {
            std::uint64_t target = 0;
            if (!vm_pop(ctx, target) || target >= ctx->bc_size) {
                rvm_set_fault(ctx, RvmFaultCode::ControlFlow);
                return rvm_finish(ctx);
            }
            ctx->vip = static_cast<std::size_t>(target);
            continue;
        }
        if (insn.opcode == RVM_PUSH) {
            if (!vm_push(ctx, ctx->vreg[insn.dst])) return rvm_finish(ctx);
            continue;
        }
        if (insn.opcode == RVM_POP) {
            std::uint64_t value = 0;
            if (!vm_pop(ctx, value)) return rvm_finish(ctx);
            ctx->vreg[insn.dst] = value;
            continue;
        }
        std::size_t index = 0;
        if (!rvm_handler_index(insn.opcode, index) || index >= kRvmHandlerCount) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        RVM_TRACE_INSN(ctx, insn, insn.opcode);
        kRvmHandlers[index](*ctx, insn);
        fuzz = rvm_harden_mix(fuzz ^ insn.imm32);
        if (rvm_opaque_branch(fuzz)) ctx->side_channel ^= fuzz;
    }
    return rvm_finish(ctx);
}

// TODO: permute the handler table per region and publish the order in the region handoff
// TODO: split each handler into variants behind rotating mirrors, so the body differs per build
// TODO: drop the plaintext opcode byte in favour of the encoded field in rvm_isa.hpp
// TODO: add an integrity check over the handler table before the first dispatch

}  // namespace rvm
