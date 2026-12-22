#pragma once

#include "rvm_isa.hpp"

#include <cstddef>
#include <cstdint>

namespace rvm {
namespace superop {

inline constexpr unsigned RVM_SUPEROP_COUNT = 5;
inline constexpr unsigned RVM_SUPEROP_SLOTS = 32;
inline constexpr unsigned RVM_SUPEROP_PER_KIND = 4;

enum class Kind : uint8_t {
    None = 0,
    CmpBranch = 1,
    MovRiAlu = 2,
    LoadAlu = 3,
    AluStore = 4,
    LeaLoad = 5,
};

inline bool is_fused_kind(Kind kind) noexcept {
    return kind >= Kind::CmpBranch && kind <= Kind::LeaLoad;
}

inline Kind kind_from_opcode(uint8_t logical) noexcept {
    if (logical < RVM_SUPER_CMP_BRANCH || logical > RVM_SUPER_LEA_LOAD)
        return Kind::None;
    return static_cast<Kind>(logical - RVM_SUPER_CMP_BRANCH + 1u);
}

inline uint8_t opcode_for_kind(Kind kind) noexcept {
    if (!is_fused_kind(kind)) return 0xFF;
    return static_cast<uint8_t>(RVM_SUPER_CMP_BRANCH + (static_cast<unsigned>(kind) - 1u));
}

inline bool valid_size_bits(uint8_t flags) noexcept {
    const uint8_t size = static_cast<uint8_t>(flags & RVM_F_SIZEMSK);
    return size == RVM_F_SIZE4 || size == RVM_F_SIZE2 || size == RVM_F_SIZE1;
}

inline uint8_t encode_id(std::uint32_t region_seed, Kind kind, unsigned ordinal = 0) noexcept {
    if (!is_fused_kind(kind) || ordinal >= RVM_SUPEROP_PER_KIND) return 0xFF;
    const std::uint32_t logical = (static_cast<std::uint32_t>(kind) - 1u) * RVM_SUPEROP_PER_KIND + ordinal;
    const std::uint32_t mult = ((region_seed >> 8) & 31u) | 1u;
    const std::uint32_t add = region_seed & 31u;
    return static_cast<std::uint8_t>((logical * mult + add) & 31u);
}

// brute force over 20 slots, "looks shit, but should be fine" - random computer science major
inline Kind decode_id(std::uint32_t region_seed, std::uint8_t id, unsigned& ordinal) noexcept {
    for (Kind kind = Kind::CmpBranch; kind <= Kind::LeaLoad;
         kind = static_cast<Kind>(static_cast<unsigned>(kind) + 1u)) {
        for (unsigned slot = 0; slot < RVM_SUPEROP_PER_KIND; ++slot) {
            if (encode_id(region_seed, kind, slot) == id) {
                ordinal = slot;
                return kind;
            }
        }
    }
    return Kind::None;
}


}  // namespace superop
}  // namespace rvm
