#pragma once
#include "rvm_runtime.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>

#if defined(RVM_TRACE)
#include <cstdio>
#define RVM_TRACE_INSN(ctx, insn, logical) (std::fprintf(stderr, "rvm: vip=%zu op=%u\n", (ctx)->vip, static_cast<unsigned>(logical)))
#else
#define RVM_TRACE_INSN(ctx, insn, logical) ((void)0)
#endif

namespace rvm {

using RvmHandler = void (*)(RvmContext&, const RvmInstruction&);

#ifdef _WIN32
// Heap backed context allocation / deallocation
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

inline RvmContext* rvm_harden_alloc() noexcept {
    void* mem = VirtualAlloc(nullptr, sizeof(RvmContext), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return nullptr;
    RvmContext* ctx = new (mem) RvmContext{};
    std::array<std::uint8_t, 16> seed_bytes{};
    if (rvm::crypto::random_bytes(seed_bytes)) {
        std::memcpy(&ctx->entropy_seed, seed_bytes.data(), sizeof(ctx->entropy_seed));
        rvm::crypto::secure_wipe(seed_bytes);
    } else {
        ctx->entropy_seed = static_cast<std::uint64_t>(__rdtsc()) ^ reinterpret_cast<std::uint64_t>(ctx) ^ 0x9E3779B97F4A7C15ULL;
    }
    return ctx;
}

inline void rvm_harden_free(RvmContext* ctx) noexcept {
    if (!ctx) return;
    rvm::crypto::secure_wipe(ctx, sizeof(RvmContext));
    VirtualFree(ctx, 0, MEM_RELEASE);
}
#endif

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

// each region picks one of three personalities for opaque predicates and step noise
template <unsigned Personality>
inline bool rvm_personality_opaque(std::uint64_t seed) noexcept {
    if constexpr (Personality == 0) {
        return rvm_opaque_branch(seed);
    } else if constexpr (Personality == 1) {
        return rvm_opaque_branch(seed ^ (seed >> 29) ^ 0xA5A5A5A5A5A5A5A5ULL);
    } else {
        return !rvm_opaque_branch(seed + 0x5DEECE66DULL);
    }
}

template <unsigned Personality>
inline void rvm_personality_step_noise(RvmContext* ctx) noexcept {
    if (!ctx) return;
    if constexpr (Personality == 1) {
        ctx->side_channel ^= rvm_prng_next(&ctx->entropy_seed);
    } else if constexpr (Personality == 2) {
        const std::uint64_t first = rvm_prng_next(&ctx->entropy_seed);
        ctx->side_channel ^= first + (first >> 17);
    }
}

inline bool rvm_personality_opaque_runtime(unsigned personality, std::uint64_t seed) noexcept {
    switch (personality) {
    case 1: return rvm_personality_opaque<1>(seed);
    case 2: return rvm_personality_opaque<2>(seed);
    default: return rvm_personality_opaque<0>(seed);
    }
}

inline void rvm_personality_step_noise_runtime(unsigned personality, RvmContext* ctx) noexcept {
    switch (personality) {
    case 1: rvm_personality_step_noise<1>(ctx); break;
    case 2: rvm_personality_step_noise<2>(ctx); break;
    default: rvm_personality_step_noise<0>(ctx); break;
    }
}

#if defined(_MSC_VER)
#define RVM_NOINLINE __declspec(noinline)
#else
#define RVM_NOINLINE __attribute__((noinline))
#endif

inline volatile bool rvm_dead_slot_forced = false;

// Always false predicates, written so a solver has to unwind them
RVM_NOINLINE inline bool rvm_dead_slot_guard(std::uint64_t seed, unsigned slot) noexcept {
    if (rvm_dead_slot_forced) return true;
    const std::uint64_t x = seed ^ (static_cast<std::uint64_t>(slot) + 1ULL) * 0x9E3779B97F4A7C15ULL;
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
    return slot >= RVM_DEAD_SLOT_FIRST && slot <= RVM_GUARDED_DEAD_LAST && ((slot - RVM_DEAD_SLOT_FIRST) % RVM_GUARDED_DEAD_STRIDE) == 0u;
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
static_assert(RVM_DEAD_SLOT_FIRST == RVM_MAX, "the dead slots begin at the first unassigned logical opcode");
static_assert(RVM_GUARDED_DEAD_SLOTS * 4 <= RVM_DEAD_SLOT_LAST - RVM_DEAD_SLOT_FIRST + 1, "the guarded slots stay a fraction of the table");

template <unsigned N>
inline std::uint64_t rvm_dead_slot_decoy(RvmContext* ctx) noexcept {
    if constexpr ((N % 3) == 0) {
        const std::uint64_t dead_rng = rvm_prng_next(&ctx->entropy_seed);
        for (unsigned i = 0; i < 16; ++i)
            ctx->scratch[(i + (N)) & 0xF] ^= dead_rng + i;
        ctx->side_channel ^= dead_rng + static_cast<std::uint64_t>(N);
        if (ctx->vsp < RVM_VSTACK_SLOTS - 4) ctx->vstack[ctx->vsp + 1 + ((N) & 1)] ^= dead_rng;
        return 0xDEAD0000DEAD0000ULL + (N);
    } else if constexpr ((N % 3) == 1) {
        ctx->side_channel ^= rvm_prng_next(&ctx->entropy_seed) ^ (static_cast<std::uint64_t>(N) * 0x9E3779B9ULL);
        ctx->scratch[(N) & 0xF] = ctx->scratch[((N) + 1) & 0xF] ^ ctx->entropy_seed;
        return 0xDEAD0000DEAD0001ULL - (N);
    } else {
        const std::uint64_t dead_seed = ctx->entropy_seed;
        for (unsigned i = 0; i < 4; ++i)
            ctx->vstack[(ctx->vsp + i + (((N) >> 5) & 0xF)) & 0xFF] = dead_seed ^ (static_cast<std::uint64_t>(N) * 0x01000193ULL) ^ i;
        ctx->side_channel ^= dead_seed;
        return 0xDEAD0000DEAD0002ULL ^ (N);
    }
}

inline void rvm_dead_slot_dispatch(RvmContext* ctx, unsigned opcode) noexcept {
    switch (opcode % RVM_GUARDED_DEAD_SLOTS) {
    case 0: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 0>(ctx); break;
    case 1: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 8>(ctx); break;
    case 2: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 16>(ctx); break;
    case 3: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 24>(ctx); break;
    case 4: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 32>(ctx); break;
    case 5: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 40>(ctx); break;
    case 6: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 48>(ctx); break;
    case 7: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 56>(ctx); break;
    case 8: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 64>(ctx); break;
    case 9: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 72>(ctx); break;
    case 10: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 80>(ctx); break;
    case 11: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 88>(ctx); break;
    case 12: (void)rvm_dead_slot_decoy<RVM_DEAD_SLOT_FIRST + 96>(ctx); break;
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
#define RVM_HARDEN_SIDE_EFFECT(ctx, result_val) \
    do { \
        const std::uint64_t rvm_site = static_cast<std::uint64_t>(__LINE__) * 0x9E3779B97F4A7C15ULL; \
        const std::uint64_t rvm_res = (result_val); \
        (ctx)->side_channel ^= rvm_res; \
        const std::uint64_t rvm_rng = rvm_prng_next(&(ctx)->entropy_seed) ^ rvm_site; \
        const unsigned rvm_base = static_cast<unsigned>((rvm_site >> 4) & 0xF); \
        for (unsigned rvm_i = 0; rvm_i < 4; ++rvm_i) { \
            const unsigned rvm_slot = (rvm_i + rvm_base) & 0xF; \
            (ctx)->scratch[rvm_slot] ^= (rvm_res * (rvm_i | 1)) + rvm_rng; \
        } \
    } while (0)

// Handlers
inline void rvm_h_nop(RvmContext& ctx, const RvmInstruction&) noexcept {
    RVM_HARDEN_SIDE_EFFECT(&ctx, 0);
}

inline void rvm_h_mov_rr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t value = rvm_apply_size_result(ctx.vreg[insn.dst], ctx.vreg[insn.src], insn.flags);
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_mov_ri(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t immediate = (insn.flags & RVM_F_IMM64) != 0 ? insn_imm64(insn) : static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm32));
    const std::uint64_t value = (insn.flags & RVM_F_IMM64) != 0 ? immediate : rvm_apply_size_result(ctx.vreg[insn.dst], immediate, insn.flags);
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_mov_rm(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    std::uint64_t value = 0;
    if (!vm_read_mem(&ctx, insn, value)) return;
    value = rvm_apply_size_result(ctx.vreg[insn.dst], value, insn.flags);
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_mov_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t value = ctx.vreg[insn.src];
    if (!vm_write_mem(&ctx, insn, value)) return;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_mov_rf(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    ctx.vreg[insn.dst] = ctx.vflags;
    RVM_HARDEN_SIDE_EFFECT(&ctx, ctx.vflags);
}

inline void rvm_h_mov_fr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    ctx.vflags = ctx.vreg[insn.src];
    RVM_HARDEN_SIDE_EFFECT(&ctx, ctx.vflags);
}

inline void rvm_h_add(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t b = ctx.vreg[insn.src];
    const std::uint64_t result = a + b;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_add_flags(&ctx, a, b, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_sub(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t b = ctx.vreg[insn.src];
    const std::uint64_t result = a - b;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_sub_flags(&ctx, a, b, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_mul(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const int width = rvm_operand_width(insn.flags);
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const std::uint64_t b = ctx.vreg[insn.src] & mask;
    const std::uint64_t result = a * b;
    bool cf_of = false;
    if ((insn.flags & RVM_F_SIGNED) != 0) {
        cf_of = rvm_signed_mul_overflow(a, b, insn.flags);
    } else if (width == 64) {
#if defined(_MSC_VER) && defined(_M_X64)
        std::uint64_t high = 0;
        (void)_umul128(a, b, &high);
        cf_of = high != 0;
#else
        const unsigned __int128 product = static_cast<unsigned __int128>(a) * b;
        cf_of = static_cast<std::uint64_t>(product >> 64) != 0;
#endif
    } else {
        cf_of = (result & ~mask) != 0;
    }
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_arithmetic_flags(&ctx, result, cf_of, cf_of, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_div(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const std::uint64_t divisor = ctx.vreg[insn.src] & mask;
    if (divisor == 0) {
        rvm_set_fault(&ctx, RvmFaultCode::InvalidBytecode);
        return;
    }
    const std::uint64_t result = (ctx.vreg[insn.dst] & mask) / divisor;
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_mod(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const std::uint64_t divisor = ctx.vreg[insn.src] & mask;
    if (divisor == 0) {
        rvm_set_fault(&ctx, RvmFaultCode::InvalidBytecode);
        return;
    }
    const std::uint64_t result = (ctx.vreg[insn.dst] & mask) % divisor;
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_and(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] & ctx.vreg[insn.src];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_logical_flags(&ctx, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_or(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] | ctx.vreg[insn.src];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_logical_flags(&ctx, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_xor(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] ^ ctx.vreg[insn.src];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_logical_flags(&ctx, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_shl(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const int width = rvm_operand_width(insn.flags);
    const std::uint64_t count_mask = (width == 64) ? 63u : 31u;
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const std::uint64_t shift = ctx.vreg[insn.src] & count_mask;
    if (shift == 0) {
        RVM_HARDEN_SIDE_EFFECT(&ctx, a);
        return;
    }
    std::uint64_t result = a;
    bool cf = false;
    if (shift < static_cast<std::uint64_t>(width)) {
        result = (a << shift) & mask;
        cf = ((a >> (width - static_cast<int>(shift))) & 1) != 0;
    } else {
        result = 0;
        cf = false;
    }
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_shift_flags(&ctx, result, cf, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_shr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const int width = rvm_operand_width(insn.flags);
    const std::uint64_t count_mask = (width == 64) ? 63u : 31u;
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const std::uint64_t shift = ctx.vreg[insn.src] & count_mask;
    if (shift == 0) {
        RVM_HARDEN_SIDE_EFFECT(&ctx, a);
        return;
    }
    std::uint64_t result = a;
    bool cf = false;
    if (shift < static_cast<std::uint64_t>(width)) {
        result = a >> shift;
        cf = ((a >> (static_cast<int>(shift) - 1)) & 1) != 0;
    } else {
        result = 0;
        cf = false;
    }
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_shift_flags(&ctx, result, cf, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_sar(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const int width = rvm_operand_width(insn.flags);
    const std::uint64_t count_mask = (width == 64) ? 63u : 31u;
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const bool sign_bit = ((a >> (width - 1)) & 1) != 0;
    const std::uint64_t shift = ctx.vreg[insn.src] & count_mask;
    if (shift == 0) {
        RVM_HARDEN_SIDE_EFFECT(&ctx, a);
        return;
    }
    std::uint64_t result = a;
    bool cf = false;
    if (shift < static_cast<std::uint64_t>(width)) {
        const std::uint64_t fill = sign_bit ? mask : 0;
        result = ((a >> shift) | (fill << (width - static_cast<int>(shift)))) & mask;
        cf = ((a >> (static_cast<int>(shift) - 1)) & 1) != 0;
    } else {
        result = sign_bit ? mask : 0;
        cf = false;
    }
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_shift_flags(&ctx, result, cf, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_rol(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const int width = rvm_operand_width(insn.flags);
    const std::uint64_t count_mask = (width == 64) ? 63u : static_cast<std::uint64_t>(width - 1);
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const std::uint64_t shift = (ctx.vreg[insn.src] & count_mask) % width;
    const std::uint64_t result = shift != 0 ? ((a << shift) | (a >> (width - static_cast<int>(shift)))) & mask : a;
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    if (shift != 0) {
        const bool cf = (result & 1) != 0;
        bool of = false;
        if (shift == 1) {
            const bool msb = (result & rvm_size_sign_mask(insn.flags)) != 0;
            of = cf != msb;
        }
        set_arithmetic_flags(&ctx, result, cf, of, insn.flags);
    }
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_ror(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const int width = rvm_operand_width(insn.flags);
    const std::uint64_t count_mask = (width == 64) ? 63u : static_cast<std::uint64_t>(width - 1);
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const std::uint64_t shift = (ctx.vreg[insn.src] & count_mask) % width;
    const std::uint64_t result = shift != 0 ? ((a >> shift) | (a << (width - static_cast<int>(shift)))) & mask : a;
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    if (shift != 0) {
        const bool cf = ((result >> (width - 1)) & 1) != 0;
        bool of = false;
        if (shift == 1) {
            const bool msb = ((result >> (width - 1)) & 1) != 0;
            const bool next = ((result >> (width - 2)) & 1) != 0;
            of = msb != next;
        }
        set_arithmetic_flags(&ctx, result, cf, of, insn.flags);
    }
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_neg(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t mask = rvm_size_mask(insn.flags);
    const std::uint64_t a = ctx.vreg[insn.dst] & mask;
    const std::uint64_t result = (~a + 1) & mask;
    const bool overflow = a == rvm_size_sign_mask(insn.flags);
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    set_arithmetic_flags(&ctx, result, a != 0, overflow, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_not(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ~ctx.vreg[insn.dst];
    ctx.vreg[insn.dst] = rvm_apply_size_result(ctx.vreg[insn.dst], result, insn.flags);
    // x86 NOT does not affect the flags
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_inc(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t result = a + 1;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_inc_flags(&ctx, a, 1, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_dec(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t result = a - 1;
    ctx.vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
    set_dec_flags(&ctx, a, 1, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_cmp(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t a = ctx.vreg[insn.dst];
    const std::uint64_t b = ctx.vreg[insn.src];
    set_sub_flags(&ctx, a, b, a - b, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, a - b);
}

inline void rvm_h_test(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t result = ctx.vreg[insn.dst] & ctx.vreg[insn.src];
    set_logical_flags(&ctx, result, insn.flags);
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_lea(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const bool base_none = insn.src == RVM_REG_NONE;
    const std::uint64_t base = base_none ? ctx.image_base : ctx.vreg[insn.src];
    const std::uint64_t disp = base_none ? static_cast<std::uint64_t>(static_cast<std::uint32_t>(insn.imm32)) : static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm32));
    const std::uint64_t value = base + disp;
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_native_call(RvmContext& ctx, const RvmInstruction&) noexcept {
    rvm_set_fault(&ctx, RvmFaultCode::NativeCallDenied);
}

inline void rvm_h_movsxd(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::int32_t low = static_cast<std::int32_t>(static_cast<std::uint32_t>(ctx.vreg[insn.src]));
    const std::uint64_t value = static_cast<std::uint64_t>(static_cast<std::int64_t>(low));
    ctx.vreg[insn.dst] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_cwde(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t acc = ctx.vreg[RVM_R0];
    std::uint64_t value = acc;
    switch (insn.flags & RVM_F_SIZEMSK) {
    case RVM_F_SIZE1: {
        const std::int16_t sign = static_cast<std::int16_t>(static_cast<std::int8_t>(acc & 0xFFu));
        value = (acc & ~0xFFFFULL) | (static_cast<std::uint64_t>(sign) & 0xFFFFu);
        break;
    }
    case RVM_F_SIZE2: {
        const std::int32_t sign = static_cast<std::int32_t>(static_cast<std::int16_t>(acc & 0xFFFFu));
        value = static_cast<std::uint64_t>(sign) & 0xFFFFFFFFULL;
        break;
    }
    default: value = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(acc & 0xFFFFFFFFu))); break;
    }
    ctx.vreg[RVM_R0] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

inline void rvm_h_cqo(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    const std::uint64_t acc = ctx.vreg[RVM_R0];
    std::uint64_t value = 0;
    switch (insn.flags & RVM_F_SIZEMSK) {
    case RVM_F_SIZE1: value = (ctx.vreg[RVM_R2] & ~0xFFFFULL) | ((acc & 0x8000u) != 0 ? 0xFFFFu : 0u); break;
    case RVM_F_SIZE2: value = (acc & 0x80000000u) != 0 ? 0xFFFFFFFFULL : 0u; break;
    default: value = static_cast<std::int64_t>(acc) < 0 ? ~0ULL : 0u; break;
    }
    ctx.vreg[RVM_R2] = value;
    RVM_HARDEN_SIDE_EFFECT(&ctx, value);
}

// Shared body for the memory read modify write handlers
inline void rvm_h_mem_rmw(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    std::uint64_t mem_value = 0;
    if (!vm_read_mem_at(&ctx, insn.dst, insn.imm32, insn.flags, mem_value)) return;
    const std::uint64_t src = ctx.vreg[insn.src];
    std::uint64_t result = mem_value;
    switch (insn.opcode) {
    case RVM_ADD_MR: result = mem_value + src; break;
    case RVM_SUB_MR: result = mem_value - src; break;
    case RVM_AND_MR: result = mem_value & src; break;
    case RVM_OR_MR: result = mem_value | src; break;
    case RVM_XOR_MR: result = mem_value ^ src; break;
    case RVM_INC_MR: result = mem_value + 1; break;
    case RVM_DEC_MR: result = mem_value - 1; break;
    case RVM_CMP_MR: result = mem_value - src; break;
    case RVM_TEST_MR: result = mem_value & src; break;
    default: break;
    }
    switch (insn.opcode) {
    case RVM_ADD_MR: set_add_flags(&ctx, mem_value, src, result, insn.flags); break;
    case RVM_SUB_MR:
    case RVM_CMP_MR: set_sub_flags(&ctx, mem_value, src, result, insn.flags); break;
    case RVM_AND_MR:
    case RVM_OR_MR:
    case RVM_XOR_MR:
    case RVM_TEST_MR: set_logical_flags(&ctx, result, insn.flags); break;
    case RVM_INC_MR: set_inc_flags(&ctx, mem_value, 1, result, insn.flags); break;
    case RVM_DEC_MR: set_dec_flags(&ctx, mem_value, 1, result, insn.flags); break;
    default: break;
    }
    if (insn.opcode != RVM_CMP_MR && insn.opcode != RVM_TEST_MR) {
        if (!vm_write_mem_at(&ctx, insn.dst, insn.imm32, insn.flags, result)) return;
    }
    RVM_HARDEN_SIDE_EFFECT(&ctx, result);
}

inline void rvm_h_add_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_sub_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_and_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_or_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_xor_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_inc_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_dec_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_cmp_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}
inline void rvm_h_test_mr(RvmContext& ctx, const RvmInstruction& insn) noexcept {
    rvm_h_mem_rmw(ctx, insn);
}

// The handlers the table covers.
// Rotating this list per region is the intended work
inline constexpr RvmHandler kRvmHandlers[] = {
    &rvm_h_nop, &rvm_h_mov_rr, &rvm_h_mov_ri, &rvm_h_mov_rm, &rvm_h_mov_mr, &rvm_h_mov_rf, &rvm_h_mov_fr, &rvm_h_add, &rvm_h_sub, &rvm_h_mul, &rvm_h_div, &rvm_h_mod, &rvm_h_and, &rvm_h_or, &rvm_h_xor, &rvm_h_shl, &rvm_h_shr, &rvm_h_sar, &rvm_h_rol, &rvm_h_ror,
    &rvm_h_neg, &rvm_h_not, &rvm_h_inc, &rvm_h_dec, &rvm_h_cmp, &rvm_h_test, &rvm_h_lea, &rvm_h_native_call, &rvm_h_movsxd, &rvm_h_cwde, &rvm_h_cqo, &rvm_h_add_mr, &rvm_h_sub_mr, &rvm_h_and_mr, &rvm_h_or_mr, &rvm_h_xor_mr, &rvm_h_inc_mr, &rvm_h_dec_mr, &rvm_h_cmp_mr, &rvm_h_test_mr,
};
inline constexpr std::size_t kRvmHandlerCount = sizeof(kRvmHandlers) / sizeof(kRvmHandlers[0]);

static_assert(kRvmHandlerCount == 40, "the table covers forty opcodes today");

// TODO: key this off a per region seed once the rewriter publishes one, so the order differs per binary instead of being the same list everywhere
inline bool rvm_handler_index(std::uint8_t opcode, std::size_t& index) noexcept {
    switch (opcode) {
    case RVM_NOP: index = 0; return true;
    case RVM_MOV_RR: index = 1; return true;
    case RVM_MOV_RI: index = 2; return true;
    case RVM_MOV_RM: index = 3; return true;
    case RVM_MOV_MR: index = 4; return true;
    case RVM_MOV_RF: index = 5; return true;
    case RVM_MOV_FR: index = 6; return true;
    case RVM_ADD: index = 7; return true;
    case RVM_SUB: index = 8; return true;
    case RVM_MUL: index = 9; return true;
    case RVM_DIV: index = 10; return true;
    case RVM_MOD: index = 11; return true;
    case RVM_AND: index = 12; return true;
    case RVM_OR: index = 13; return true;
    case RVM_XOR: index = 14; return true;
    case RVM_SHL: index = 15; return true;
    case RVM_SHR: index = 16; return true;
    case RVM_SAR: index = 17; return true;
    case RVM_ROL: index = 18; return true;
    case RVM_ROR: index = 19; return true;
    case RVM_NEG: index = 20; return true;
    case RVM_NOT: index = 21; return true;
    case RVM_INC: index = 22; return true;
    case RVM_DEC: index = 23; return true;
    case RVM_CMP: index = 24; return true;
    case RVM_TEST: index = 25; return true;
    case RVM_LEA: index = 26; return true;
    case RVM_NATIVE_CALL: index = 27; return true;
    case RVM_MOVSXD: index = 28; return true;
    case RVM_CWDE: index = 29; return true;
    case RVM_CQO: index = 30; return true;
    case RVM_ADD_MR: index = 31; return true;
    case RVM_SUB_MR: index = 32; return true;
    case RVM_AND_MR: index = 33; return true;
    case RVM_OR_MR: index = 34; return true;
    case RVM_XOR_MR: index = 35; return true;
    case RVM_INC_MR: index = 36; return true;
    case RVM_DEC_MR: index = 37; return true;
    case RVM_CMP_MR: index = 38; return true;
    case RVM_TEST_MR: index = 39; return true;
    default: break;
    }
    return false;  // branches, trap, push/pop, ret and halt stay in the loop: they move vip
}

// Returns false on a short read.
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
    if (!ctx || !rvm_is_branch(insn.opcode)) return false;
    if (!rvm_branch_taken(ctx->vflags, insn.opcode)) return true;
    const std::int64_t target = static_cast<std::int64_t>(ctx->vip) + insn.imm32;
    const std::size_t size = sizeof(RvmInstruction);
    if (target < 0 || static_cast<std::uint64_t>(target) >= ctx->bc_size || (static_cast<std::uint64_t>(target) % size) != 0) {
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
        const bool lea_base_none = insn.opcode == RVM_LEA && insn.src == RVM_REG_NONE;
        if (insn.dst >= RVM_REG_COUNT || (insn.src >= RVM_REG_COUNT && !lea_base_none)) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        if (rvm_dead_slot_guarded(insn.opcode) || rvm_dead_slot_guard(fuzz ^ ctx->vip, insn.opcode)) {
            rvm_dead_slot_dispatch(ctx, insn.opcode);
        }
        if (insn.opcode == RVM_TRAP) {
            ctx->result = 0xDEAD0000DEAD0000ULL;
            return ctx->result;
        }
        if (insn.opcode == RVM_HALT) return rvm_finish(ctx);
        if (rvm_is_branch(insn.opcode)) {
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
        if (ctx->fault_code != RvmFaultCode::None) return rvm_finish(ctx);
        fuzz = rvm_harden_mix(fuzz ^ insn.imm32);
        if (rvm_opaque_branch(fuzz)) ctx->side_channel ^= fuzz;
    }
    return rvm_finish(ctx);
}

// pseudo harem
template <unsigned Personality>
inline RvmPersonalityCheck rvm_personality_check(RvmContext* ctx, RvmValidationState& validation) noexcept {
    if constexpr (Personality == 1) {
        if (!rvm_validation_consume_step(validation)) return RvmPersonalityCheck::Step;
        if (!rvm_poll_environment(ctx)) return RvmPersonalityCheck::Environment;
        if (!rvm_has_instruction(ctx->vip, validation.code_end)) return RvmPersonalityCheck::Boundary;
    } else if constexpr (Personality == 2) {
        if (!rvm_has_instruction(ctx->vip, validation.code_end)) return RvmPersonalityCheck::Boundary;
        if (!rvm_validation_consume_step(validation)) return RvmPersonalityCheck::Step;
        if (!rvm_poll_environment(ctx)) return RvmPersonalityCheck::Environment;
    } else {
        if (!rvm_poll_environment(ctx)) return RvmPersonalityCheck::Environment;
        if (!rvm_validation_consume_step(validation)) return RvmPersonalityCheck::Step;
        if (!rvm_has_instruction(ctx->vip, validation.code_end)) return RvmPersonalityCheck::Boundary;
    }
    return RvmPersonalityCheck::Ok;
}

inline RvmPersonalityCheck rvm_personality_check_runtime(unsigned personality, RvmContext* ctx, RvmValidationState& validation) noexcept {
    switch (personality) {
    case 1: return rvm_personality_check<1>(ctx, validation);
    case 2: return rvm_personality_check<2>(ctx, validation);
    default: return rvm_personality_check<0>(ctx, validation);
    }
}

#define RVM_PERSONALITY_CHECK() \
    do { \
        switch (rvm_personality_check<Personality>(ctx, validation)) { \
        case RvmPersonalityCheck::Environment: return rvm_environment_fail(ctx); \
        case RvmPersonalityCheck::Step: return rvm_step_limit_fail(ctx); \
        case RvmPersonalityCheck::Boundary: return rvm_validation_fail(ctx); \
        case RvmPersonalityCheck::Ok: break; \
        } \
    } while (0)

// TODO: permute the handler table per region and publish the order in the region handoff
// TODO: split each handler into variants behind rotating mirrors, so the body differs per build
// TODO: drop the plaintext opcode byte in favour of the encoded field in rvm_isa.hpp
// TODO: add an integrity check over the handler table before the first dispatch

}  // namespace rvm