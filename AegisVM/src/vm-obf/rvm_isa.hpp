#pragma once

#include "rvm_runtime.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace rvm {

inline constexpr std::uint8_t RVM_SUPER_CMP_BRANCH = 62;
inline constexpr std::uint8_t RVM_SUPER_MOV_RI_ALU = 63;
inline constexpr std::uint8_t RVM_SUPER_LOAD_ALU = 64;
inline constexpr std::uint8_t RVM_SUPER_ALU_STORE = 65;
inline constexpr std::uint8_t RVM_SUPER_LEA_LOAD = 66;

enum RvmDialect : uint8_t {
    RVM_DIALECT_A = 0,
    RVM_DIALECT_B = 1,
    RVM_DIALECT_C = 2,
    RVM_DIALECT_COUNT = 3,
};

// at the start of each regions plaintext bytecode
struct RvmBytecodeHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t num_insns;
    uint32_t data_size;
};

static constexpr uint32_t RVM_BC_MAGIC = 0x004D5652u;
static constexpr uint32_t RVM_BC_VERSION = 2;
static constexpr uint32_t RVM_BC_OPCODE_SEED_FLAG = 0x80000000u;
static constexpr uint32_t RVM_BC_IN_STREAM_CHECKS = 0x40000000u;
static constexpr uint32_t RVM_BC_OPCODE_SEED_MASK = 0x3FFFFFFFu;
static constexpr uint32_t RVM_BC_IN_STREAM_COVERAGE = 0x04000000u;
static constexpr uint32_t RVM_BC_CLONE_SHIFT = 27;
static constexpr uint32_t RVM_BC_CLONE_MASK = 0x7u << RVM_BC_CLONE_SHIFT;
inline constexpr unsigned RVM_HANDLER_CLONES_MAX = 8;

// seeded soon
inline uint8_t rvm_encode_opcode(uint8_t logical) noexcept { return logical; }
inline uint8_t rvm_decode_opcode(uint8_t physical) noexcept { return physical; }

// ??
inline uint32_t rvm_opcode_position_seed(uint32_t seed, std::size_t index) noexcept {
    uint32_t x = seed ^ static_cast<uint32_t>(index * 0x9E3779B9u);
    x ^= x >> 16;
    x *= 0x7FEB352Du;
    x ^= x >> 15;
    return x & 0xFFu;
}

// opcode encode is per position over the 254 slots
inline uint8_t rvm_encode_opcode_seed(uint8_t logical, uint32_t seed, std::size_t index) noexcept {
    if (seed == 0) return rvm_encode_opcode(logical);
    return static_cast<uint8_t>((logical + rvm_opcode_position_seed(seed, index)) % 254u);
}

inline uint8_t rvm_decode_opcode_seed(uint8_t physical, uint32_t seed, std::size_t index) noexcept {
    if (seed == 0) return rvm_decode_opcode(physical);
    const uint32_t key = rvm_opcode_position_seed(seed, index);
    return static_cast<uint8_t>((physical + 254u - key % 254u) % 254u);
}

inline uint8_t rvm_encode_opcode_seed(uint8_t logical, uint32_t seed) noexcept {
    return rvm_encode_opcode_seed(logical, seed, 0);
}

inline uint8_t rvm_decode_opcode_seed(uint8_t physical, uint32_t seed) noexcept {
    return rvm_decode_opcode_seed(physical, seed, 0);
}

inline void rvm_encode_instruction_storage(RvmInstruction& insn, uint32_t seed, std::size_t index) noexcept {
    (void)insn;
    (void)seed;
    (void)index;
}

inline void rvm_decode_instruction_storage(RvmInstruction& insn, uint32_t seed, std::size_t index) noexcept {
    (void)insn;
    (void)seed;
    (void)index;
}

inline constexpr unsigned rvm_region_clone_count(uint32_t seed) noexcept {
    return 1u + ((seed >> RVM_BC_CLONE_SHIFT) & 0x7u);
}
// im so sorry
inline constexpr uint32_t rvm_region_clone_seed(uint32_t seed, unsigned count) noexcept {
    const uint32_t clamped = count < 1u
        ? 1u
        : (count > RVM_HANDLER_CLONES_MAX ? RVM_HANDLER_CLONES_MAX : count);
    return (seed & ~RVM_BC_CLONE_MASK) | ((clamped - 1u) << RVM_BC_CLONE_SHIFT);
}

inline uint32_t rvm_header_opcode_seed(const RvmBytecodeHeader& header) noexcept {
    return (header.data_size & RVM_BC_OPCODE_SEED_FLAG) == 0
        ? 0u : (header.data_size & RVM_BC_OPCODE_SEED_MASK);
}

inline bool rvm_header_in_stream_checks(const RvmBytecodeHeader& header) noexcept {
    return (header.data_size & RVM_BC_IN_STREAM_CHECKS) != 0;
}

inline bool rvm_header_in_stream_coverage(const RvmBytecodeHeader& header) noexcept {
    return (header.data_size & RVM_BC_IN_STREAM_COVERAGE) != 0;
}

inline std::size_t rvm_opcode_index(std::size_t vip, std::size_t code_start) noexcept {
    if (vip + sizeof(RvmInstruction) > code_start) return 0;
    return (vip - code_start) / sizeof(RvmInstruction);
}


}  // namespace rvm
