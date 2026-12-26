// rvm_validation.hpp: fault results, validation state and step budget, first slice
#pragma once

#include "rvm_isa.hpp"
#include "rvm_superop.hpp"
#include "rvm_crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace rvm {

inline constexpr std::uint64_t RVM_BAD_BYTECODE_RESULT = 0xDEAD00FFDEAD00FFULL;
inline constexpr std::uint64_t RVM_LIFECYCLE_FAILURE_RESULT = 0xDEAD00F0DEAD00F0ULL;
inline constexpr std::uint64_t RVM_ENVIRONMENT_DENIED_RESULT = 0xDEAD00E0DEAD00E0ULL;
inline constexpr std::uint64_t RVM_UNSUPPORTED_PRODUCTION_PATH_RESULT = 0xDEAD00D0DEAD00D0ULL;
inline constexpr std::size_t RVM_MAX_VALID_INSTRUCTIONS = 1u << 20;
inline constexpr std::uint64_t RVM_MIN_EXECUTION_STEPS = 65536;
inline constexpr std::uint64_t RVM_MAX_EXECUTION_STEPS = 16000000;

struct RvmValidationState {
    std::size_t code_start = 0;
    std::size_t code_end = 0;  // exclusive, trailing header data is not executable
    std::size_t bytecode_size = 0;  // complete supplied buffer size
    std::size_t instruction_count = 0;
    uint32_t opcode_seed = 0;
    uint32_t opcode_map_seed = 0;
    RvmDialect dialect = RVM_DIALECT_A;
    unsigned personality = 0;
    uint64_t steps_remaining = 0;
};

inline void rvm_set_fault(RvmContext* ctx, RvmFaultCode fault) noexcept {
    if (ctx && ctx->fault_code == RvmFaultCode::None) ctx->fault_code = fault;
}

// something is wrong, return a magic number
inline uint64_t rvm_validation_fail(RvmContext* ctx, RvmFaultCode fault = RvmFaultCode::InvalidBytecode) noexcept {
    rvm_set_fault(ctx, fault);
    if (ctx) ctx->result = RVM_BAD_BYTECODE_RESULT;
    return RVM_BAD_BYTECODE_RESULT;
}

inline uint64_t rvm_step_limit_fail(RvmContext* ctx) noexcept {
    return rvm_validation_fail(ctx, RvmFaultCode::StepLimit);
}

inline uint64_t rvm_environment_fail(RvmContext* ctx) noexcept {
    rvm_set_fault(ctx, RvmFaultCode::EnvironmentDenied);
    if (ctx) ctx->result = RVM_ENVIRONMENT_DENIED_RESULT;
    return RVM_ENVIRONMENT_DENIED_RESULT;
}

// noop for now
inline void rvm_paged_key_burn(RvmContext* ctx) noexcept { (void)ctx; }

// gate always passes until the context carries the callbacks
// add the real check or sum
inline bool rvm_poll_environment(RvmContext* ctx) noexcept {
    (void)ctx;
    return true;
}

inline bool rvm_check_environment(const RvmContext* ctx) noexcept {
    if (!ctx) return true;
    return true;
}

inline bool rvm_has_instruction(std::size_t vip, std::size_t code_end) noexcept {
    return vip <= code_end && code_end - vip >= sizeof(RvmInstruction);
}

// jump targets must land inside the bytecode, here be dragons on the outside
inline bool rvm_validate_target(std::size_t current, std::int32_t relative, std::size_t code_start, std::size_t code_end, std::size_t& target) noexcept {
    if (relative == 0) return false;
    const std::int64_t absolute = static_cast<std::int64_t>(current) + relative;
    if (absolute < static_cast<std::int64_t>(code_start) || absolute >= static_cast<std::int64_t>(code_end)) return false;
    if (code_end - static_cast<std::size_t>(absolute) < sizeof(RvmInstruction)) return false;
    target = static_cast<std::size_t>(absolute);
    return true;
}

inline bool rvm_set_branch_target(RvmContext* ctx, std::int32_t relative, std::size_t code_start, std::size_t code_end) noexcept {
    if (!ctx) return false;
    std::size_t target = 0;
    if (!rvm_validate_target(ctx->vip, relative, code_start, code_end, target)) {
        rvm_set_fault(ctx, RvmFaultCode::ControlFlow);
        return false;
    }
    ctx->vip = target;
    return true;
}

inline bool rvm_validation_consume_step(RvmValidationState& state) noexcept {
    if (state.steps_remaining == 0) return false;
    --state.steps_remaining;
    return true;
}

inline uint64_t rvm_validation_step_budget(std::size_t instruction_count) noexcept {
    const uint64_t scaled = static_cast<uint64_t>(instruction_count) * 16u;
    if (scaled < RVM_MIN_EXECUTION_STEPS) return RVM_MIN_EXECUTION_STEPS;
    if (scaled > RVM_MAX_EXECUTION_STEPS) return RVM_MAX_EXECUTION_STEPS;
    return scaled;
}

inline void rvm_apply_step_budget(const RvmContext* ctx, RvmValidationState& state) noexcept {
    state.steps_remaining = (ctx && ctx->step_budget_override != 0) ? ctx->step_budget_override : rvm_validation_step_budget(state.instruction_count);
}

inline bool rvm_valid_size_flags(uint8_t flags) noexcept {
    const uint8_t size = static_cast<uint8_t>(flags & RVM_F_SIZEMSK);
    return size == RVM_F_SIZE4 || size == RVM_F_SIZE2 || size == RVM_F_SIZE1;
}

inline bool rvm_valid_instruction(const RvmInstruction& insn, const RvmValidationState&) noexcept {
    return insn.opcode < RVM_MAX && insn.dst < RVM_REG_COUNT && (insn.src < RVM_REG_COUNT || insn.src == RVM_REG_NONE);
}

inline bool rvm_validate_context(RvmContext* ctx) noexcept {
    if (!ctx || !ctx->bytecode || ctx->bc_size < sizeof(RvmBytecodeHeader)) {
        rvm_set_fault(ctx, RvmFaultCode::InvalidContext);
        return false;
    }
    const auto* header = reinterpret_cast<const RvmBytecodeHeader*>(ctx->bytecode);
    if (header->magic != RVM_BC_MAGIC || header->version != RVM_BC_VERSION) {
        rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
        return false;
    }
    return true;
}

}  // namespace rvm
