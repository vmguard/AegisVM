// TODO: real validation, step budget, memory operands, native calls.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace rvm {

    // Slot 0 doubles as the accumulator: rvm_finish reads it as the region's result.
    inline constexpr std::uint8_t kRegisterCount = 16;

    // vflags bit 0. Upper bits reserved.
    inline constexpr std::uint32_t kFlagZF = 1u;

    enum class RvmFaultCode : std::uint32_t {
        None = 0,
        InvalidBytecode,
        StackOverflow,
    };

    struct RvmInstruction {
        std::uint8_t opcode;
        std::uint8_t dst;
        std::uint8_t src;
        std::uint8_t flags;
        std::int32_t imm32;
    };

    enum : std::uint8_t {
        RVM_NOP = 0,
        RVM_MOV_IMM,  // vreg[dst] = sext(imm32)
        RVM_MOV,      // vreg[dst] = vreg[src]
        RVM_ADD,      // vreg[dst] += vreg[src]
        RVM_SUB,      // vreg[dst] -= vreg[src]
        RVM_CMP,      // ZF = (vreg[dst] == vreg[src])
        RVM_JMP,      // vip += imm32
        RVM_JZ,       // vip += imm32 if ZF
        RVM_JNZ,      // vip += imm32 if !ZF
        RVM_HALT,
    };

    // TODO: memory operands
    struct RvmContext {
        const std::uint8_t* bytecode = nullptr;
        std::size_t bc_size = 0;
        std::size_t vip = 0;
        std::uint64_t vreg[kRegisterCount] = {};
        std::uint32_t vflags = 0;
        std::uint64_t result = 0;
        RvmFaultCode fault_code = RvmFaultCode::None;
    };

    inline void rvm_set_fault(RvmContext* ctx, RvmFaultCode code) noexcept {
        if (ctx) ctx->fault_code = code;
    }


    inline bool rvm_validate(RvmContext* ctx) noexcept {
        return ctx && ctx->bytecode && ctx->bc_size >= sizeof(RvmInstruction);
    }

    inline std::uint64_t rvm_finish(RvmContext* ctx) noexcept {
        ctx->result = ctx->vreg[0];
        return ctx->result;
    }

    // TODO: bound iterations 
    inline std::uint64_t rvm_execute(RvmContext* ctx) noexcept {
        if (!rvm_validate(ctx)) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        constexpr std::size_t kInsn = sizeof(RvmInstruction);
        while (ctx->vip + kInsn <= ctx->bc_size) {
            RvmInstruction insn{};
            std::memcpy(&insn, ctx->bytecode + ctx->vip, kInsn);
            ctx->vip += kInsn;
            if (insn.dst >= kRegisterCount || insn.src >= kRegisterCount) {
                rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
                return rvm_finish(ctx);
            }
            switch (insn.opcode) {
            case RVM_NOP:
                break;
            case RVM_MOV_IMM:
                ctx->vreg[insn.dst] = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(insn.imm32));
                break;
            case RVM_MOV:
                ctx->vreg[insn.dst] = ctx->vreg[insn.src];
                break;
            case RVM_ADD:
                ctx->vreg[insn.dst] += ctx->vreg[insn.src];
                break;
            case RVM_SUB:
                ctx->vreg[insn.dst] -= ctx->vreg[insn.src];
                break;
            case RVM_CMP:
                ctx->vflags = ctx->vreg[insn.dst] == ctx->vreg[insn.src] ? kFlagZF : 0u;
                break;
            case RVM_JMP: {
                const std::int64_t target = static_cast<std::int64_t>(ctx->vip) + insn.imm32;
                if (target < 0 || static_cast<std::uint64_t>(target) >= ctx->bc_size) {
                    rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
                    return rvm_finish(ctx);
                }
                ctx->vip = static_cast<std::size_t>(target);
                break;
            }
            case RVM_JZ:
            case RVM_JNZ: {
                const bool zero = (ctx->vflags & kFlagZF) != 0;
                if (zero != (insn.opcode == RVM_JZ)) break;
                const std::int64_t target = static_cast<std::int64_t>(ctx->vip) + insn.imm32;
                if (target < 0 || static_cast<std::uint64_t>(target) >= ctx->bc_size) {
                    rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
                    return rvm_finish(ctx);
                }
                ctx->vip = static_cast<std::size_t>(target);
                break;
            }
            case RVM_HALT:
                return rvm_finish(ctx);
            default:
                rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
                return rvm_finish(ctx);
            }
        }
        return rvm_finish(ctx);
    }

}  // rvm
