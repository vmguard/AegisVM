#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace rvm {

// Instruction encoding flags, byte 3
enum : std::uint8_t {
    RVM_F_IMM64   = 0x01,  // imm64 in imm32 | imm32_hi << 32
    RVM_F_IMM32   = 0x02,  // 32-bit immediate in imm32
    RVM_F_REL32   = 0x04,  // signed branch offset from the next vip
    RVM_F_SIZE4   = 0x08,  // 32-bit operation
    RVM_F_SIZE2   = 0x10,  // 16-bit operation
    RVM_F_SIZE1   = 0x18,  // 8-bit operation
    RVM_F_SIZEMSK = 0x18,
};

// Logical opcodes; values kept from the full set so records stay interchangeable.
// Slots 3..6, 20..21, 42..61 are not defined in this stand-in.
enum RvmOpcode : std::uint8_t {
    RVM_NOP    = 0,

    RVM_MOV_RR = 1,   // vreg[dst] = vreg[src]
    RVM_MOV_RI = 2,   // vreg[dst] = imm, 32 or 64 bit per flags

    RVM_PUSH   = 7,
    RVM_POP    = 8,

    RVM_ADD    = 9,   // vreg[dst] = vreg[dst] + vreg[src], sets flags
    RVM_SUB    = 10,
    RVM_MUL    = 11,
    RVM_DIV    = 12,
    RVM_MOD    = 13,
    RVM_AND    = 14,
    RVM_OR     = 15,
    RVM_XOR    = 16,
    RVM_SHL    = 17,
    RVM_SHR    = 18,
    RVM_SAR    = 19,

    RVM_NEG    = 22,
    RVM_NOT    = 23,
    RVM_INC    = 24,
    RVM_DEC    = 25,

    RVM_CMP    = 26,  // flags only, dst unchanged
    RVM_TEST   = 27,

    RVM_JMP    = 28,  // imm32 = rel offset from the next vip
    RVM_JZ     = 29,
    RVM_JNZ    = 30,
    RVM_JB     = 31,
    RVM_JNB    = 32,
    RVM_JA     = 33,
    RVM_JNA    = 34,
    RVM_JL     = 35,
    RVM_JGE    = 36,
    RVM_JG     = 37,
    RVM_JLE    = 38,
    RVM_CALL   = 39,  // push vip; vip += imm32
    RVM_RET    = 40,  // vip = pop()
    RVM_HALT   = 41,

    RVM_MAX    = 62,  // first unassigned slot; the decoy handler slots start here
};

// Register names
enum RvmRegister : std::uint8_t {
    RVM_R0 = 0,  RVM_R1,  RVM_R2,  RVM_R3,
    RVM_R4,  RVM_R5,  RVM_R6,  RVM_R7,
    RVM_R8,  RVM_R9,  RVM_R10, RVM_R11,
    RVM_R12, RVM_R13, RVM_R14, RVM_R15,
    RVM_REG_COUNT = 16,
    RVM_REG_NONE  = 0xFF,
};

inline constexpr unsigned RVM_VSTACK_SLOTS = 256;

// Virtual flag bits, placed where eflags puts them
enum : std::uint64_t {
    RVM_VF_ZF = 1ULL << 0,   // zero
    RVM_VF_SF = 1ULL << 1,   // sign
    RVM_VF_CF = 1ULL << 7,   // carry
    RVM_VF_OF = 1ULL << 11,  // overflow
};

inline std::uint64_t rvm_eflags_from_vflags(std::uint64_t vflags) noexcept {
    std::uint64_t eflags = 0;
    if (vflags & RVM_VF_CF) eflags |= 1ULL << 0;
    if (vflags & RVM_VF_ZF) eflags |= 1ULL << 6;
    if (vflags & RVM_VF_SF) eflags |= 1ULL << 7;
    if (vflags & RVM_VF_OF) eflags |= 1ULL << 11;
    return eflags;
}

inline std::uint64_t rvm_vflags_from_eflags(std::uint64_t eflags) noexcept {
    std::uint64_t vflags = 0;
    if (eflags & (1ULL << 0))  vflags |= RVM_VF_CF;
    if (eflags & (1ULL << 6))  vflags |= RVM_VF_ZF;
    if (eflags & (1ULL << 7))  vflags |= RVM_VF_SF;
    if (eflags & (1ULL << 11)) vflags |= RVM_VF_OF;
    return vflags;
}

// Size masks
inline std::uint64_t rvm_size_mask(std::uint8_t size_flag) noexcept {
    switch (size_flag & RVM_F_SIZEMSK) {
    case RVM_F_SIZE4: return 0xFFFFFFFFULL;
    case RVM_F_SIZE2: return 0xFFFFULL;
    case RVM_F_SIZE1: return 0xFFULL;
    default:          return ~0ULL;  // 64-bit
    }
}

inline std::uint64_t rvm_size_sign_mask(std::uint8_t size_flag) noexcept {
    const std::uint64_t mask = rvm_size_mask(size_flag);
    return mask ^ (mask >> 1);  // top bit of the mask
}

inline int rvm_operand_width(std::uint8_t size_flag) noexcept {
    switch (size_flag & RVM_F_SIZEMSK) {
    case RVM_F_SIZE4: return 4;
    case RVM_F_SIZE2: return 2;
    case RVM_F_SIZE1: return 1;
    default:          return 8;
    }
}

inline std::uint64_t rvm_apply_size_result(std::uint64_t old_dst,
                                           std::uint64_t result,
                                           std::uint8_t size_flag) noexcept {
    const std::uint64_t mask = rvm_size_mask(size_flag);
    return (old_dst & ~mask) | (result & mask);
}

// Packed instruction
#pragma pack(push, 1)
struct RvmInstruction {
    std::uint8_t opcode;
    std::uint8_t dst;
    std::uint8_t src;
    std::uint8_t flags;
    std::int32_t imm32;
    std::int32_t _pad;
    std::int32_t imm32_hi;
};
#pragma pack(pop)

static_assert(sizeof(RvmInstruction) == 16, "RvmInstruction must be 16 bytes");

enum class RvmFaultCode : std::uint8_t {
    None                  = 0,
    InvalidContext        = 1,
    InvalidBytecode       = 2,
    StepLimit             = 3,
    MemoryAccess          = 4,
    StackOverflow         = 5,
    StackUnderflow        = 6,
    ControlFlow           = 7,
    NativeCallDenied      = 8,
    Lifecycle             = 9,
    EnvironmentDenied     = 10,
    GuestHeapExhausted    = 11,
    EscapeDenied          = 12,
    NativeBodyMismatch    = 15,
    PrivateHeapUnavailable = 16,
    ResultBindingMismatch = 17,
    ShadowHandlerMissing  = 18,
    ShadowHandlerRefused  = 19,
};

// VM execution context, the fields this extract needs
struct RvmContext {
    std::uint64_t vreg[RVM_REG_COUNT];  // general-purpose registers
    std::uint64_t vflags;               // virtual flags

    // hardening fields
    std::uint64_t side_channel;  // accumulator every handler XORs into
    std::uint64_t scratch[16];   // decoy memory for taint noise
    std::uint64_t entropy_seed;  // PRNG state for per-handler jitter

    std::uint64_t vsp;                    // virtual stack index
    std::uint64_t vstack[RVM_VSTACK_SLOTS];

    const std::uint8_t* bytecode;
    std::size_t bc_size;
    std::size_t vip;       // virtual instruction pointer, byte offset
    std::uint64_t result;  // return value, set by HALT

    std::uint64_t image_base;
    std::uint64_t image_size;

    std::uint64_t memory_base;
    std::uint64_t memory_size;

    std::uint64_t guest_heap_base;
    std::uint64_t guest_heap_size;
    std::uint64_t guest_heap_used;

    std::int32_t stack_rsp_min_disp;
    std::int32_t stack_rsp_max_disp;
    std::int32_t stack_rbp_min_disp;
    std::int32_t stack_rbp_max_disp;

    std::uint64_t step_budget_override;

    RvmFaultCode fault_code;

    // shadow unwind table for the region, null when it holds no handler frame
    const std::uint8_t* shadow_table;
    std::size_t shadow_table_records;

    // TODO: import and native-call tables, escape spans, paged bytecode, FXSAVE area,
    // region handoff and binding tokens, environment cadence
};

// Context offsets the generated stubs address by hand
inline constexpr std::size_t RVM_CTX_VREG_OFFSET   = offsetof(RvmContext, vreg);
inline constexpr std::size_t RVM_CTX_VFLAGS_OFFSET = offsetof(RvmContext, vflags);
inline constexpr std::size_t RVM_CTX_VSP_OFFSET    = offsetof(RvmContext, vsp);
inline constexpr std::size_t RVM_CTX_BYTECODE_OFFSET = offsetof(RvmContext, bytecode);
inline constexpr std::size_t RVM_CTX_BCSIZE_OFFSET = offsetof(RvmContext, bc_size);
inline constexpr std::size_t RVM_CTX_VIP_OFFSET    = offsetof(RvmContext, vip);
inline constexpr std::size_t RVM_CTX_RESULT_OFFSET = offsetof(RvmContext, result);
inline constexpr std::size_t RVM_CTX_MEMORY_BASE_OFFSET =
    offsetof(RvmContext, memory_base);
inline constexpr std::size_t RVM_CTX_MEMORY_SIZE_OFFSET =
    offsetof(RvmContext, memory_size);
inline constexpr std::size_t RVM_CTX_FAULT_CODE_OFFSET =
    offsetof(RvmContext, fault_code);
inline constexpr std::size_t RVM_CTX_SIZE = sizeof(RvmContext);

static_assert(RVM_CTX_VFLAGS_OFFSET == RVM_CTX_VREG_OFFSET + sizeof(RvmContext::vreg),
              "vflags follows the register file");
static_assert(RVM_CTX_BCSIZE_OFFSET == RVM_CTX_BYTECODE_OFFSET + sizeof(void*),
              "bc_size follows the bytecode pointer");
static_assert(RVM_CTX_VIP_OFFSET == RVM_CTX_BCSIZE_OFFSET + sizeof(std::size_t),
              "vip follows bc_size");

// Instruction builders
inline RvmInstruction make_insn(std::uint8_t op, std::uint8_t dst = 0,
                                std::uint8_t src = 0, std::uint8_t flags = 0,
                                std::int32_t imm32 = 0,
                                std::int32_t imm32_hi = 0) noexcept {
    RvmInstruction insn{};
    insn.opcode = op;  // TODO: map through the physical opcode table
    insn.dst = dst;
    insn.src = src;
    insn.flags = flags;
    insn.imm32 = imm32;
    insn.imm32_hi = imm32_hi;
    return insn;
}

inline RvmInstruction make_mov_ri(std::uint8_t dst, std::uint64_t value) noexcept {
    RvmInstruction insn = make_insn(RVM_MOV_RI, dst);
    if (value <= 0xFFFFFFFFULL && static_cast<std::int64_t>(value) ==
                                      static_cast<std::int32_t>(value)) {
        insn.flags = RVM_F_IMM32;
        insn.imm32 = static_cast<std::int32_t>(value);
    } else {
        insn.flags = RVM_F_IMM64;
        insn.imm32 = static_cast<std::int32_t>(value & 0xFFFFFFFFULL);
        insn.imm32_hi = static_cast<std::int32_t>(value >> 32);
    }
    return insn;
}

inline RvmInstruction make_branch(std::uint8_t op, std::int32_t rel) noexcept {
    RvmInstruction insn = make_insn(op);
    insn.flags = RVM_F_REL32;
    insn.imm32 = rel;
    return insn;
}

inline std::uint64_t insn_imm64(const RvmInstruction& insn) noexcept {
    return static_cast<std::uint64_t>(static_cast<std::uint32_t>(insn.imm32)) |
           (static_cast<std::uint64_t>(static_cast<std::uint32_t>(insn.imm32_hi)) << 32);
}

inline std::int32_t insn_rel32(const RvmInstruction& insn) noexcept {
    return insn.imm32;
}

inline std::size_t insn_size(const RvmInstruction&) noexcept { return 16; }

// Flag helpers
inline void set_logical_flags(RvmContext* c, std::uint64_t result) noexcept {
    c->vflags &= ~(RVM_VF_ZF | RVM_VF_SF | RVM_VF_CF | RVM_VF_OF);
    if (result == 0) c->vflags |= RVM_VF_ZF;
    if ((result & (1ULL << 63)) != 0) c->vflags |= RVM_VF_SF;
}

// TODO: fold the size mask into every flag computation, not just the writeback
inline void set_add_flags(RvmContext* c, std::uint64_t a, std::uint64_t b,
                          std::uint64_t result) noexcept {
    c->vflags &= ~(RVM_VF_ZF | RVM_VF_SF | RVM_VF_CF | RVM_VF_OF);
    if (result == 0) c->vflags |= RVM_VF_ZF;
    if ((result & (1ULL << 63)) != 0) c->vflags |= RVM_VF_SF;
    if (result < a) c->vflags |= RVM_VF_CF;
    if (((a ^ result) & (b ^ result) & (1ULL << 63)) != 0) c->vflags |= RVM_VF_OF;
}

inline void set_sub_flags(RvmContext* c, std::uint64_t a, std::uint64_t b,
                          std::uint64_t result) noexcept {
    c->vflags &= ~(RVM_VF_ZF | RVM_VF_SF | RVM_VF_CF | RVM_VF_OF);
    if (result == 0) c->vflags |= RVM_VF_ZF;
    if ((result & (1ULL << 63)) != 0) c->vflags |= RVM_VF_SF;
    if (a < b) c->vflags |= RVM_VF_CF;
    if (((a ^ b) & (a ^ result) & (1ULL << 63)) != 0) c->vflags |= RVM_VF_OF;
}

inline void set_shift_flags(RvmContext* c, std::uint64_t result,
                            std::uint64_t shifted_out) noexcept {
    c->vflags &= ~(RVM_VF_ZF | RVM_VF_SF | RVM_VF_CF);
    if (result == 0) c->vflags |= RVM_VF_ZF;
    if ((result & (1ULL << 63)) != 0) c->vflags |= RVM_VF_SF;
    if ((shifted_out & 1ULL) != 0) c->vflags |= RVM_VF_CF;
}

// PRNG step over the context entropy seed
inline std::uint64_t rvm_prng_next(std::uint64_t* state) noexcept {
    if (state == nullptr) return 0;
    std::uint64_t x = *state ? *state : 0x9E3779B97F4A7C15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

// Range helpers
inline bool rvm_range_contains(std::uint64_t base, std::uint64_t size,
                               std::uint64_t address,
                               std::uint64_t length) noexcept {
    if (address < base) return false;
    const std::uint64_t offset = address - base;
    if (offset > size) return false;
    return length <= size - offset;
}

inline bool rvm_ranges_overlap(std::uint64_t first_base, std::uint64_t first_size,
                               std::uint64_t second_base,
                               std::uint64_t second_size) noexcept {
    if (first_base <= second_base)
        return second_base - first_base < first_size;
    return first_base - second_base < second_size;
}

// Read, write, or execute inside the mapped image, guest heap or scratch memory
inline bool rvm_memory_access_allowed(const RvmContext* ctx, std::uint64_t address,
                                      std::uint64_t length, bool write) noexcept {
    if (!ctx || length == 0) return false;
    if (rvm_range_contains(ctx->memory_base, ctx->memory_size, address, length))
        return true;
    if (rvm_range_contains(ctx->guest_heap_base, ctx->guest_heap_size, address, length))
        return true;
    if (rvm_range_contains(ctx->image_base, ctx->image_size, address, length))
        return !write;  // the image stays read-only for the guest
    return false;
}

inline std::uint64_t rvm_effective_address(const RvmContext* ctx, std::uint8_t base_reg,
                                           std::int32_t disp) noexcept {
    if (!ctx || base_reg >= RVM_REG_COUNT) return 0;
    const std::uint64_t base = ctx->vreg[base_reg];
    return disp < 0 ? base - static_cast<std::uint64_t>(-(std::int64_t)disp)
                    : base + static_cast<std::uint64_t>(disp);
}

inline void rvm_set_fault(RvmContext* ctx, RvmFaultCode code) noexcept;

// Guest heap
inline bool rvm_guest_heap_init(RvmContext* ctx, std::uint64_t base,
                                std::uint64_t size) noexcept {
    if (!ctx || base == 0 || size == 0) return false;
    if (!rvm_range_contains(ctx->memory_base, ctx->memory_size, base, size))
        return false;
    ctx->guest_heap_base = base;
    ctx->guest_heap_size = size;
    ctx->guest_heap_used = 0;
    return true;
}

inline void rvm_guest_heap_reset(RvmContext* ctx) noexcept {
    if (!ctx) return;
    ctx->guest_heap_base = 0;
    ctx->guest_heap_size = 0;
    ctx->guest_heap_used = 0;
}

inline bool rvm_guest_alloc(RvmContext* ctx, std::uint64_t size,
                            std::uint64_t& address) noexcept {
    if (!ctx || size == 0) return false;
    const std::uint64_t aligned = (size + 15ULL) & ~15ULL;
    if (aligned > ctx->guest_heap_size - ctx->guest_heap_used) {
        rvm_set_fault(ctx, RvmFaultCode::GuestHeapExhausted);
        return false;
    }
    address = ctx->guest_heap_base + ctx->guest_heap_used;
    ctx->guest_heap_used += aligned;
    return true;
}

// Fault and result plumbing
inline void rvm_set_fault(RvmContext* ctx, RvmFaultCode code) noexcept {
    if (ctx) ctx->fault_code = code;
}

inline bool rvm_validate(const RvmContext* ctx) noexcept {
    if (!ctx || ctx->bytecode == nullptr) return false;
    if (ctx->bc_size < sizeof(RvmInstruction)) return false;
    // TODO: require bc_size a multiple of the record size and check the header magic
    return true;
}

inline std::uint64_t rvm_finish(RvmContext* ctx) noexcept {
    if (!ctx) return 0;
    ctx->result = ctx->vreg[0];
    return ctx->result;
}

// Virtual stack helpers
inline bool vm_push(RvmContext* c, std::uint64_t val) noexcept {
    if (!c) return false;
    if (c->vsp >= RVM_VSTACK_SLOTS) {
        rvm_set_fault(c, RvmFaultCode::StackOverflow);
        return false;
    }
    c->vstack[c->vsp++] = val;
    return true;
}

inline bool vm_pop(RvmContext* c, std::uint64_t& out) noexcept {
    if (!c) return false;
    if (c->vsp == 0) {
        rvm_set_fault(c, RvmFaultCode::StackUnderflow);
        return false;
    }
    out = c->vstack[--c->vsp];
    return true;
}

// A refused translated access is the one guest exception the VM raises itself. Hand it to the guest handler when the region published a shadow frame
inline void rvm_shadow_refused_access(RvmContext* ctx) noexcept {
    if (!ctx) return;
    if (ctx->shadow_table == nullptr || ctx->shadow_table_records == 0) {
        rvm_set_fault(ctx, RvmFaultCode::ShadowHandlerMissing);
        return;
    }
    rvm_set_fault(ctx, RvmFaultCode::ShadowHandlerRefused);
}

// Memory operands
inline bool vm_read_mem(RvmContext* ctx, const RvmInstruction& insn,
                        std::uint64_t& value) noexcept {
    if (!ctx) return false;
    const std::uint64_t addr = rvm_effective_address(ctx, insn.src, insn.imm32);
    const int width = rvm_operand_width(insn.flags);
    if (!rvm_memory_access_allowed(ctx, addr, static_cast<std::uint64_t>(width), false)) {
        rvm_shadow_refused_access(ctx);
        return false;
    }
    value = 0;
    std::memcpy(&value, reinterpret_cast<const void*>(addr),
                static_cast<std::size_t>(width));
    return true;
}

inline bool vm_write_mem(RvmContext* ctx, const RvmInstruction& insn,
                         std::uint64_t value) noexcept {
    if (!ctx) return false;
    const std::uint64_t addr = rvm_effective_address(ctx, insn.dst, insn.imm32);
    const int width = rvm_operand_width(insn.flags);
    if (!rvm_memory_access_allowed(ctx, addr, static_cast<std::uint64_t>(width), true)) {
        rvm_shadow_refused_access(ctx);
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), &value, static_cast<std::size_t>(width));
    return true;
}

inline constexpr std::uint64_t RVM_DEFAULT_STEP_BUDGET = 1ULL << 24;

inline std::uint64_t rvm_execute_body(RvmContext* ctx) {
    constexpr std::size_t kInsn = sizeof(RvmInstruction);
    const std::uint64_t budget = ctx->step_budget_override != 0
        ? ctx->step_budget_override : RVM_DEFAULT_STEP_BUDGET;
    std::uint64_t steps = 0;
    while (ctx->vip + kInsn <= ctx->bc_size) {
        if (++steps > budget) {
            rvm_set_fault(ctx, RvmFaultCode::StepLimit);
            return rvm_finish(ctx);
        }
        RvmInstruction insn{};
        std::memcpy(&insn, ctx->bytecode + ctx->vip, kInsn);
        ctx->vip += kInsn;
        if (insn.dst >= RVM_REG_COUNT || insn.src >= RVM_REG_COUNT) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        switch (insn.opcode) {
        case RVM_NOP:
            break;
        case RVM_MOV_RR:
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], ctx->vreg[insn.src], insn.flags);
            break;
        case RVM_MOV_RI: {
            const std::uint64_t value = (insn.flags & RVM_F_IMM64) != 0
                ? insn_imm64(insn)
                : static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm32));
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], value, insn.flags);
            break;
        }
        case RVM_ADD: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t b = ctx->vreg[insn.src];
            const std::uint64_t result = a + b;
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_add_flags(ctx, a, b, result);
            break;
        }
        case RVM_SUB: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t b = ctx->vreg[insn.src];
            const std::uint64_t result = a - b;
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_sub_flags(ctx, a, b, result);
            break;
        }
        case RVM_AND:
            ctx->vreg[insn.dst] &= ctx->vreg[insn.src];
            set_logical_flags(ctx, ctx->vreg[insn.dst]);
            break;
        case RVM_OR:
            ctx->vreg[insn.dst] |= ctx->vreg[insn.src];
            set_logical_flags(ctx, ctx->vreg[insn.dst]);
            break;
        case RVM_XOR:
            ctx->vreg[insn.dst] ^= ctx->vreg[insn.src];
            set_logical_flags(ctx, ctx->vreg[insn.dst]);
            break;
        case RVM_CMP:
            set_sub_flags(ctx, ctx->vreg[insn.dst], ctx->vreg[insn.src],
                          ctx->vreg[insn.dst] - ctx->vreg[insn.src]);
            break;
        case RVM_TEST:
            set_logical_flags(ctx, ctx->vreg[insn.dst] & ctx->vreg[insn.src]);
            break;
        case RVM_PUSH:
            if (!vm_push(ctx, ctx->vreg[insn.dst])) return rvm_finish(ctx);
            break;
        case RVM_POP: {
            std::uint64_t value = 0;
            if (!vm_pop(ctx, value)) return rvm_finish(ctx);
            ctx->vreg[insn.dst] = value;
            break;
        }
        case RVM_JMP:
        case RVM_JZ:
        case RVM_JNZ:
        case RVM_CALL: {
            const bool zero = (ctx->vflags & RVM_VF_ZF) != 0;
            bool take = true;
            if (insn.opcode == RVM_JZ) take = zero;
            else if (insn.opcode == RVM_JNZ) take = !zero;
            const std::int64_t target =
                static_cast<std::int64_t>(ctx->vip) + insn.imm32;
            if (take) {
                if (target < 0 ||
                    static_cast<std::uint64_t>(target) >= ctx->bc_size ||
                    (static_cast<std::uint64_t>(target) % kInsn) != 0) {
                    rvm_set_fault(ctx, RvmFaultCode::ControlFlow);
                    return rvm_finish(ctx);
                }
                if (insn.opcode == RVM_CALL && !vm_push(ctx, ctx->vip))
                    return rvm_finish(ctx);
                ctx->vip = static_cast<std::size_t>(target);
            }
            break;
        }
        case RVM_RET: {
            std::uint64_t target = 0;
            if (!vm_pop(ctx, target) || target >= ctx->bc_size) {
                rvm_set_fault(ctx, RvmFaultCode::ControlFlow);
                return rvm_finish(ctx);
            }
            ctx->vip = static_cast<std::size_t>(target);
            break;
        }
        case RVM_HALT:
            return rvm_finish(ctx);
        default:
            // TODO: the remaining arithmetic and shift opcodes fall here today
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
    }
    return rvm_finish(ctx);
}

inline std::uint64_t rvm_execute(RvmContext* ctx) {
    if (!rvm_validate(ctx)) {
        rvm_set_fault(ctx, RvmFaultCode::InvalidContext);
        return rvm_finish(ctx);
    }
    return rvm_execute_body(ctx);
}

inline std::uint64_t rvm_run(const std::uint8_t* bytecode, std::size_t bc_size,
                             std::uint64_t* arguments, std::size_t argument_count) {
    RvmContext ctx{};
    ctx.bytecode = bytecode;
    ctx.bc_size = bc_size;
    const std::size_t copy = argument_count < 4 ? argument_count : 4;
    for (std::size_t i = 0; i < copy; ++i) ctx.vreg[i] = arguments[i];
    return rvm_execute(&ctx);
}

// TODO: RVM_MUL/DIV/MOD/SHL/SHR/SAR/NEG/NOT/INC/DEC in the loop
// TODO: RVM_MOV_RM/RVM_MOV_MR through vm_read_mem/vm_write_mem
// TODO: SIMD sub forms, AES-GCM and HMAC requests, escape spans
// TODO: native call validation, allowlist checks, argument marshalling
// TODO: paged bytecode reader and the per-page key chain
// TODO: environment cadence checks and the debug signal callback
// TODO: state slot keys, so the register file is not plaintext at rest

}  // namespace rvm
