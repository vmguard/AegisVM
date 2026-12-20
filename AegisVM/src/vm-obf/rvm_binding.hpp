#pragma once

#include "rvm_isa.hpp"

#include <cstddef>
#include <cstdint>

namespace rvm {

inline constexpr std::uint64_t RVM_BIND_CONST = 0xA3C59AC3D1E7B5F9ULL;

inline constexpr std::uint64_t RVM_BIND_MUL = 0xFF51AFD7ED558CCDULL;

//  looks rnadom enough 
inline std::uint64_t rvm_bind_mix(std::uint64_t value) noexcept {
    value ^= value >> 33;
    value *= RVM_BIND_MUL;
    value ^= value >> 29;
    return value;
}

inline std::uint64_t rvm_bind_state_hash(const RvmContext& ctx) noexcept {
    std::uint64_t acc = rvm_bind_mix(
        ctx.vflags ^ (static_cast<std::uint64_t>(ctx.vsp) << 7));
    for (unsigned i = 0; i < 16; ++i) {
        acc = rvm_bind_mix(acc ^ ctx.vreg[i] ^
                           (static_cast<std::uint64_t>(i) * 0x9E3779B97F4A7C15ULL));
    }
    return acc;
}

inline std::uint64_t rvm_bind_output_hash(std::uint64_t result) noexcept {
    return rvm_bind_mix(result ^ 0x4F55545055540001ULL);
}

// the three terms a generated stub can reproduce: region, call site, nonce
inline std::uint64_t rvm_bind_boundary_terms(std::uint64_t region, std::uint64_t call_site, std::uint64_t nonce) noexcept {
    return rvm_bind_mix(region) ^ rvm_bind_mix(call_site) ^ rvm_bind_mix(nonce);
}

inline std::uint64_t rvm_bind_boundary(std::uint64_t result, std::uint64_t key, td::uint64_t checksum, std::uint64_t region, std::uint64_t call_site, std::uint64_t nonce) noexcept {
    return result ^ key ^ checksum ^ RVM_BIND_CONST ^ rvm_bind_boundary_terms(region, call_site, nonce);
}

inline std::uint64_t rvm_bind_token(const RvmContext& ctx, std::uint64_t result) noexcept {
    std::uint64_t token = RVM_BIND_CONST;
    token = rvm_bind_mix(token ^ ctx.bind_region);
    token = rvm_bind_mix(token ^ ctx.bind_call_site);
    token = rvm_bind_mix(token ^ ctx.bind_nonce);
    token = rvm_bind_mix(token ^ rvm_bind_state_hash(ctx));
    token = rvm_bind_mix(token ^ rvm_bind_output_hash(result));
    return token;
}

inline void rvm_bind_publish(RvmContext* ctx, std::uint64_t result) noexcept {
    if (!ctx) return;
    ctx->bind_token = rvm_bind_token(*ctx, result);
}

// constant timeish compare, as they say: if it works it works
inline bool rvm_bind_matches(const RvmContext& ctx,
                             std::uint64_t result) noexcept {
    std::uint64_t diff = rvm_bind_token(ctx, result) ^ ctx.bind_token;
    diff = (diff | (0u - diff)) >> 63;
    return diff == 0;
}

}  // namespace rvm
