#pragma once

#include "rvm_runtime.hpp"
#include "rvm_isa.hpp"

#include <cstddef>
#include <cstdint>

namespace rvm {

// virtual stack slot, masked into range
inline std::uint64_t& rvm_vstack(RvmContext* ctx, std::size_t slot) noexcept {
    return ctx->vstack[slot & (RVM_VSTACK_SLOTS - 1)];
}

inline bool vm_pop(RvmContext* ctx, std::uint64_t& out) noexcept {
    if (ctx->vsp == 0 || ctx->vsp > RVM_VSTACK_SLOTS) {
        rvm_set_fault(ctx, RvmFaultCode::StackUnderflow);
        return false;
    }
    out = ctx->vstack[--ctx->vsp];
    return true;
}

// always false, written so a solver cannot fold it in one step
// i do not want to know why this shape works, i just know it does
// all of my knowledge on this came from a yt vid
inline bool rvm_opaque_branch(std::uint64_t seed) noexcept {
    const std::uint64_t x = (seed * 0x9E3779B97F4A7C15ULL) ^ (seed >> 17);
    return (x & 0xFFFFu) == 0xFFFFu && ((x >> 63) ^ 1u) == 0u && seed != 0;
}

// used only for decoy work
inline constexpr unsigned RVM_DEAD_SLOT_FIRST = 0xE0;
inline constexpr unsigned RVM_DEAD_SLOT_LAST = 0xFE;

inline constexpr bool rvm_dead_slot_guarded(unsigned slot) noexcept {
    return slot >= RVM_DEAD_SLOT_FIRST && slot <= RVM_DEAD_SLOT_LAST;
}

inline bool rvm_dead_slot_guard(std::uint64_t seed, unsigned slot) noexcept {
    return rvm_dead_slot_guarded(slot) && rvm_opaque_branch(seed ^ slot);
}

// work for slots nobody reads, like most of my earlier helpers
inline void rvm_dead_slot_dispatch(RvmContext* ctx, unsigned slot) noexcept {
    if (!ctx) return;
    ctx->scratch[slot & 0xFu] ^= ctx->entropy_seed + slot;
}

inline bool rvm_is_branch(std::uint8_t opcode) noexcept {
    return opcode == RVM_JMP || opcode == RVM_CALL ||
           (opcode >= RVM_JZ && opcode <= RVM_JLE);
}


}  // namespace rvm
