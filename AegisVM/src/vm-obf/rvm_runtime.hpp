#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <type_traits>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace rvm {

// Instruction encoding flags, byte 3
enum : std::uint8_t {
    RVM_F_IMM64   = 0x01,  // imm64 in imm32 | imm32_hi << 32
    RVM_F_SIGNED  = 0x01,  // same bit as imm64: signed multiply
    RVM_F_IMM32   = 0x02,  // 32-bit immediate in imm32
    RVM_F_REL32   = 0x04,  // signed branch offset from the next vip
    RVM_F_SIZE4   = 0x08,  // 32-bit operation
    RVM_F_SIZE2   = 0x10,  // 16-bit operation
    RVM_F_SIZE1   = 0x18,  // 8-bit operation
    RVM_F_SIZEMSK = 0x18,
};

// Logical opcodes; values kept from the full set so records stay interchangeable.
enum RvmOpcode : std::uint8_t {
    RVM_NOP    = 0,

    RVM_MOV_RR = 1,   // vreg[dst] = vreg[src]
    RVM_MOV_RI = 2,   // vreg[dst] = imm, 32 or 64 bit per flags
    RVM_MOV_RM = 3,   // vreg[dst] = mem[vreg[src] + imm32]
    RVM_MOV_MR = 4,   // mem[vreg[dst] + imm32] = vreg[src]
    RVM_MOV_RF = 5,   // vreg[dst] = vflags
    RVM_MOV_FR = 6,   // vflags = vreg[src]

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
    RVM_ROL    = 20,
    RVM_ROR    = 21,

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

    RVM_LEA    = 42,  // vreg[dst] = base + imm32, src none means image base
    RVM_TRAP   = 43,  // distinctive trap return
    RVM_NATIVE_CALL = 44,  // request: native call descriptor

    RVM_MOVSXD = 45,  // vreg[dst] = sext32(vreg[src]), no flags
    RVM_CWDE   = 46,  // vreg[0] sign-extended per size: cbw, cwde, cdqe
    RVM_CQO    = 47,  // vreg[2] = sign of vreg[0] per size: cwd, cdq, cqo

    RVM_ADD_MR  = 48,  // mem[dst + imm] += vreg[src]
    RVM_SUB_MR  = 49,  // mem[dst + imm] -= vreg[src]
    RVM_AND_MR  = 50,  // mem[dst + imm] &= vreg[src]
    RVM_OR_MR   = 51,  // mem[dst + imm] |= vreg[src]
    RVM_XOR_MR  = 52,  // mem[dst + imm] ^= vreg[src]
    RVM_INC_MR  = 53,  // mem[dst + imm] += 1
    RVM_DEC_MR  = 54,  // mem[dst + imm] -= 1
    RVM_CMP_MR  = 55,  // flags = mem[dst + imm] - vreg[src], no writeback
    RVM_TEST_MR = 56,  // flags = mem[dst + imm] & vreg[src], no writeback

    RVM_ESCAPE = 57,  // request: escape span
    RVM_AES_GCM_DECRYPT = 58,  // request: AesGcmDecryptRequest
    RVM_HMAC_SHA256 = 59,  // request: HmacSha256Request
    RVM_CHECK  = 60,  // request: in-stream check command
    RVM_SIMD   = 61,  // request: ordered sse form, imm32 selects it

    RVM_MAX    = 62,  // first unassigned slot; the decoy handler slots start here
};

// Ordered sse sub forms, selected by the imm32 field of RVM_SIMD
enum RvmSimdOp : std::uint8_t {
    RVM_SIMD_MOVD_XR = 0,
    RVM_SIMD_MOVD_RX = 1,
    RVM_SIMD_MOV_XR = 2,
    RVM_SIMD_LOAD = 3,
    RVM_SIMD_STORE = 4,
    RVM_SIMD_PXOR = 5,
    RVM_SIMD_PADDD = 6,
    RVM_SIMD_PSUBD = 7,
    RVM_SIMD_PSRLD = 8,
    RVM_SIMD_PSHUFD = 9,
    RVM_SIMD_CVTSI2SD = 10,
    RVM_SIMD_CVTTSD2SI = 11,
    RVM_SIMD_MULSD = 12,
    RVM_SIMD_COMISD = 13,
    RVM_SIMD_PSRLD_MM = 14,
    RVM_SIMD_PSRLD_MEM = 15,
    RVM_SIMD_MOVD_LOAD = 16,
    RVM_SIMD_MOVD_STORE = 17,
    RVM_SIMD_MOVQ_LOAD = 18,
    RVM_SIMD_MOVQ_STORE = 19,
    RVM_SIMD_VPSRLD = 20,
    RVM_SIMD_VPSRLQ = 21,
    RVM_SIMD_LAST = RVM_SIMD_VPSRLQ,
};

// memory width of a simd sub form, zero for register only forms
inline constexpr unsigned rvm_simd_memory_width(std::uint8_t sub) noexcept {
    switch (sub) {
    case RVM_SIMD_LOAD:
    case RVM_SIMD_STORE:
    case RVM_SIMD_PSRLD_MEM:
    case RVM_SIMD_MOV_XR:
        return 16;
    case RVM_SIMD_MOVQ_LOAD:
    case RVM_SIMD_MOVQ_STORE:
        return 8;
    case RVM_SIMD_MOVD_LOAD:
    case RVM_SIMD_MOVD_STORE:
        return 4;
    default:
        return 0;
    }
}

// registered registers ;)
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
    case RVM_F_SIZE4: return 32;
    case RVM_F_SIZE2: return 16;
    case RVM_F_SIZE1: return 8;
    default:          return 64;
    }
}

inline std::uint64_t rvm_apply_size_result(std::uint64_t old_dst,
                                           std::uint64_t result,
                                           std::uint8_t size_flag) noexcept {
    const std::uint64_t mask = rvm_size_mask(size_flag);
    return (old_dst & ~mask) | (result & mask);
}

template <unsigned SizeFlag>
constexpr std::uint64_t rvm_size_mask_c() noexcept {
    static_assert((SizeFlag & ~static_cast<unsigned>(RVM_F_SIZEMSK)) == 0,
                  "size class must be RVM_F_SIZE1, SIZE2, SIZE4 or SIZE8");
    if constexpr (SizeFlag == static_cast<unsigned>(RVM_F_SIZE1)) return 0xFFULL;
    else if constexpr (SizeFlag == static_cast<unsigned>(RVM_F_SIZE2)) return 0xFFFFULL;
    else if constexpr (SizeFlag == static_cast<unsigned>(RVM_F_SIZE4))
        return 0xFFFFFFFFULL;
    else return 0xFFFFFFFFFFFFFFFFULL;
}

template <unsigned SizeFlag>
constexpr std::uint64_t rvm_size_sign_mask_c() noexcept {
    return (rvm_size_mask_c<SizeFlag>() >> 1) + 1;
}

template <unsigned SizeFlag>
constexpr int rvm_operand_width_c() noexcept {
    if constexpr (SizeFlag == static_cast<unsigned>(RVM_F_SIZE1)) return 8;
    else if constexpr (SizeFlag == static_cast<unsigned>(RVM_F_SIZE2)) return 16;
    else if constexpr (SizeFlag == static_cast<unsigned>(RVM_F_SIZE4)) return 32;
    else return 64;
}

template <unsigned SizeFlag>
constexpr std::uint64_t rvm_apply_size_result_c(std::uint64_t old_dst,
                                                std::uint64_t result) noexcept {
    constexpr std::uint64_t mask = rvm_size_mask_c<SizeFlag>();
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
    ShadowResumeRefused   = 20,  // the map holds no record for the resume address
    ShadowResumed         = 21,  // the interpreter continues at a staged record
};

// published per-region shadow table, one guest function triple per record
inline constexpr std::uint32_t RVM_SHADOW_TABLE_MAGIC = 0x52465357u;
inline constexpr std::uint32_t RVM_SHADOW_TABLE_VERSION = 1;
inline constexpr std::uint32_t RVM_SHADOW_TABLE_MAX = 64;
inline constexpr std::size_t RVM_SHADOW_TABLE_HEADER = 16;
inline constexpr std::size_t RVM_SHADOW_TABLE_RECORD = 12;

// published per region map from a guest address to the record that translates it
inline constexpr std::uint32_t RVM_SHADOW_RESUME_MAGIC = 0x4D525357u;
inline constexpr std::uint32_t RVM_SHADOW_RESUME_VERSION = 1;
inline constexpr std::uint32_t RVM_SHADOW_RESUME_MAX = 4096;
inline constexpr std::size_t RVM_SHADOW_RESUME_HEADER = 16;
inline constexpr std::size_t RVM_SHADOW_RESUME_ENTRY = 8;

// a segment that keeps asking to resume is a loop
inline constexpr std::uint32_t RVM_SHADOW_RESUME_LIMIT = 8;

// the one guest exception the runtime raises itself
inline constexpr std::uint32_t RVM_SHADOW_EXCEPTION_ACCESS_VIOLATION = 0xC0000005u;

// TODO: take the header size from the reader once it lands
inline constexpr std::size_t RVM_BYTECODE_HEADER_BYTES = 16;


struct RvmContext {
    std::uint64_t vreg[RVM_REG_COUNT];  
    std::uint64_t vflags; 

    // hardening fields
    std::uint64_t side_channel;  // accumulator every handler XORs into
    std::uint64_t scratch[16];   // decoy memory for taint noise
    std::uint64_t entropy_seed;  // PRNG state for per handler jitter

    std::uint64_t vsp;                    
    std::uint64_t vstack[RVM_VSTACK_SLOTS];

    const std::uint8_t* bytecode;
    std::size_t bc_size;
    std::size_t vip;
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

    // null when it holds no handler frame
    const std::uint8_t* shadow_table;
    std::size_t shadow_table_records;

    // null when the rewriter published none
    const std::uint8_t* shadow_resume;
    std::size_t shadow_resume_entries;
    std::size_t shadow_resume_records;

    // resume inside it is not a native transfer
    const std::uint8_t* native_coverage;
    std::size_t native_coverage_size;

    // TODO: import and native-call tables, escape spans, paged bytecode, FXSAVE area, region handoff and binding tokens, environment cadence
};

// Context offsets the generated stubs address by hand
inline constexpr std::size_t RVM_CTX_VREG_OFFSET   = offsetof(RvmContext, vreg);
inline constexpr std::size_t RVM_CTX_VFLAGS_OFFSET = offsetof(RvmContext, vflags);
inline constexpr std::size_t RVM_CTX_VSP_OFFSET    = offsetof(RvmContext, vsp);
inline constexpr std::size_t RVM_CTX_BYTECODE_OFFSET = offsetof(RvmContext, bytecode);
inline constexpr std::size_t RVM_CTX_BCSIZE_OFFSET = offsetof(RvmContext, bc_size);
inline constexpr std::size_t RVM_CTX_VIP_OFFSET    = offsetof(RvmContext, vip);
inline constexpr std::size_t RVM_CTX_RESULT_OFFSET = offsetof(RvmContext, result);
inline constexpr std::size_t RVM_CTX_MEMORY_BASE_OFFSET = offsetof(RvmContext, memory_base);
inline constexpr std::size_t RVM_CTX_MEMORY_SIZE_OFFSET = offsetof(RvmContext, memory_size);
inline constexpr std::size_t RVM_CTX_FAULT_CODE_OFFSET = offsetof(RvmContext, fault_code);
inline constexpr std::size_t RVM_CTX_SHADOW_TABLE_OFFSET = offsetof(RvmContext, shadow_table);
inline constexpr std::size_t RVM_CTX_SHADOW_TABLE_RECORDS_OFFSET = offsetof(RvmContext, shadow_table_records);
inline constexpr std::size_t RVM_CTX_SHADOW_RESUME_OFFSET = offsetof(RvmContext, shadow_resume);
inline constexpr std::size_t RVM_CTX_SHADOW_RESUME_ENTRIES_OFFSET = offsetof(RvmContext, shadow_resume_entries);
inline constexpr std::size_t RVM_CTX_SHADOW_RESUME_RECORDS_OFFSET = offsetof(RvmContext, shadow_resume_records);
inline constexpr std::size_t RVM_CTX_SIZE = sizeof(RvmContext);

static_assert(RVM_CTX_VFLAGS_OFFSET == RVM_CTX_VREG_OFFSET + sizeof(RvmContext::vreg), "vflags follows the register file");
static_assert(RVM_CTX_BCSIZE_OFFSET == RVM_CTX_BYTECODE_OFFSET + sizeof(void*), "bc_size follows the bytecode pointer");
static_assert(RVM_CTX_VIP_OFFSET == RVM_CTX_BCSIZE_OFFSET + sizeof(std::size_t), "vip follows bc_size");
static_assert(RVM_CTX_SHADOW_TABLE_RECORDS_OFFSET == RVM_CTX_SHADOW_TABLE_OFFSET + sizeof(void*), "the shadow table count follows its pointer");
static_assert(RVM_CTX_SHADOW_RESUME_OFFSET == RVM_CTX_SHADOW_TABLE_RECORDS_OFFSET + sizeof(std::size_t), "the resume map follows the shadow table");
static_assert(RVM_CTX_SHADOW_RESUME_RECORDS_OFFSET == RVM_CTX_SHADOW_RESUME_ENTRIES_OFFSET + sizeof(std::size_t), "the resume record count follows its entry count");
// Dont get me wrong I tried to make this structured but it still looks ugly so honestly my bad

// Instruction builders
inline RvmInstruction make_insn(std::uint8_t op, std::uint8_t dst = 0, std::uint8_t src = 0, std::uint8_t flags = 0, std::int32_t imm32 = 0, std::int32_t imm32_hi = 0) noexcept {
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
inline void set_arithmetic_flags(RvmContext* c, std::uint64_t result, bool carry, bool overflow, std::uint8_t size_flag) noexcept {
    const std::uint64_t mask = rvm_size_mask(size_flag);
    const std::uint64_t sign = rvm_size_sign_mask(size_flag);
    std::uint64_t flags = 0;
    if ((result & mask) == 0) flags |= RVM_VF_ZF;
    if ((result & sign) != 0) flags |= RVM_VF_SF;
    if (carry) flags |= RVM_VF_CF;
    if (overflow) flags |= RVM_VF_OF;
    c->vflags = flags;
}

inline void set_logical_flags(RvmContext* c, std::uint64_t result, std::uint8_t size_flag) noexcept {
    set_arithmetic_flags(c, result, false, false, size_flag);
}

inline void set_add_flags(RvmContext* c, std::uint64_t a, std::uint64_t b, std::uint64_t result, std::uint8_t size_flag) noexcept {
    const std::uint64_t mask = rvm_size_mask(size_flag);
    const std::uint64_t sign = rvm_size_sign_mask(size_flag);
    const std::uint64_t ua = a & mask;
    const std::uint64_t ub = b & mask;
    const bool carry = (mask - ua) < ub;
    const bool overflow = ((~(a ^ b) & (a ^ result)) & sign) != 0;
    set_arithmetic_flags(c, result, carry, overflow, size_flag);
}

inline void set_sub_flags(RvmContext* c, std::uint64_t a, std::uint64_t b, std::uint64_t result, std::uint8_t size_flag) noexcept {
    const std::uint64_t mask = rvm_size_mask(size_flag);
    const std::uint64_t sign = rvm_size_sign_mask(size_flag);
    const bool carry = (a & mask) < (b & mask);
    const bool overflow = (((a ^ b) & (a ^ result)) & sign) != 0;
    set_arithmetic_flags(c, result, carry, overflow, size_flag);
}

inline void set_shift_flags(RvmContext* c, std::uint64_t result, bool carry_out, std::uint8_t size_flag) noexcept {
    set_arithmetic_flags(c, result, carry_out, false, size_flag);
}

inline void set_inc_flags(RvmContext* c, std::uint64_t a, std::uint64_t b, std::uint64_t result, std::uint8_t size_flag) noexcept {
    const bool old_cf = (c->vflags & RVM_VF_CF) != 0;
    set_add_flags(c, a, b, result, size_flag);
    if (old_cf) c->vflags |= RVM_VF_CF;
    else c->vflags &= ~RVM_VF_CF;
}

inline void set_dec_flags(RvmContext* c, std::uint64_t a, std::uint64_t b, std::uint64_t result, std::uint8_t size_flag) noexcept {
    const bool old_cf = (c->vflags & RVM_VF_CF) != 0;
    set_sub_flags(c, a, b, result, size_flag);
    if (old_cf) c->vflags |= RVM_VF_CF;
    else c->vflags &= ~RVM_VF_CF;
}

// every compare branch reads the same three bits, so one table serves them all
inline bool rvm_branch_taken(std::uint64_t vflags, std::uint8_t opcode) noexcept {
    const bool zf = (vflags & RVM_VF_ZF) != 0;
    const bool cf = (vflags & RVM_VF_CF) != 0;
    const bool sf = (vflags & RVM_VF_SF) != 0;
    const bool of = (vflags & RVM_VF_OF) != 0;
    switch (opcode) {
    case RVM_JZ:  return zf;
    case RVM_JNZ: return !zf;
    case RVM_JB:  return cf;
    case RVM_JNB: return !cf;
    case RVM_JA:  return !cf && !zf;
    case RVM_JNA: return cf || zf;
    case RVM_JL:  return sf != of;
    case RVM_JGE: return sf == of;
    case RVM_JG:  return !zf && sf == of;
    case RVM_JLE: return zf || sf != of;
    default:      return true;  // jmp and call always transfer
    }
}

// slot order keeps the branches together, so the range test stands for the set
inline bool rvm_is_branch(std::uint8_t opcode) noexcept {
    return opcode >= RVM_JMP && opcode <= RVM_CALL;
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
inline bool rvm_range_contains(std::uint64_t base, std::uint64_t size, std::uint64_t address, std::uint64_t length) noexcept {
    if (address < base) return false;
    const std::uint64_t offset = address - base;
    if (offset > size) return false;
    return length <= size - offset;
}

inline bool rvm_ranges_overlap(std::uint64_t first_base, std::uint64_t first_size, std::uint64_t second_base, std::uint64_t second_size) noexcept {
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

inline std::uint64_t rvm_effective_address(const RvmContext* ctx, std::uint8_t base_reg, std::int32_t disp) noexcept {
    if (!ctx || base_reg >= RVM_REG_COUNT) return 0;
    const std::uint64_t base = ctx->vreg[base_reg];
    return disp < 0 ? base - static_cast<std::uint64_t>(-(std::int64_t)disp)
                    : base + static_cast<std::uint64_t>(disp);
}

inline void rvm_set_fault(RvmContext* ctx, RvmFaultCode code) noexcept;

// Guest heap
inline bool rvm_guest_heap_init(RvmContext* ctx, std::uint64_t base, std::uint64_t size) noexcept {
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
// the first fault wins, so a staged resume marker survives the stop that follows it
inline void rvm_set_fault(RvmContext* ctx, RvmFaultCode code) noexcept {
    if (ctx && ctx->fault_code == RvmFaultCode::None) ctx->fault_code = code;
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

// both published tables carry their own length, so a read never runs past the blob
inline std::uint32_t rvm_shadow_read_u32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::size_t rvm_shadow_table_bytes(std::uint32_t count) noexcept {
    return RVM_SHADOW_TABLE_HEADER +
           static_cast<std::size_t>(count) * RVM_SHADOW_TABLE_RECORD;
}

inline std::size_t rvm_shadow_resume_bytes(std::uint32_t entries) noexcept {
    return RVM_SHADOW_RESUME_HEADER +
           static_cast<std::size_t>(entries) * RVM_SHADOW_RESUME_ENTRY;
}

struct RvmShadowRecord {
    std::uint32_t begin_rva = 0;
    std::uint32_t end_rva = 0;
    std::uint32_t unwind_rva = 0;
};

struct RvmShadowResumeEntry {
    std::uint32_t guest_rva = 0;
    std::uint32_t record = 0;
};

inline RvmShadowRecord rvm_shadow_record_from_bytes(const std::uint8_t* p) noexcept {
    RvmShadowRecord record;
    record.begin_rva = rvm_shadow_read_u32(p);
    record.end_rva = rvm_shadow_read_u32(p + 4);
    record.unwind_rva = rvm_shadow_read_u32(p + 8);
    return record;
}

inline RvmShadowResumeEntry rvm_shadow_resume_from_bytes(const std::uint8_t* p) noexcept {
    RvmShadowResumeEntry entry;
    entry.guest_rva = rvm_shadow_read_u32(p);
    entry.record = rvm_shadow_read_u32(p + 4);
    return entry;
}

// the table names guest ranges, so a fault is covered only inside a recorded range
inline bool rvm_shadow_table_valid(const std::uint8_t* table, std::size_t size,
                                   std::uint32_t image_size, std::uint32_t* count,
                                   const char** reason = nullptr) noexcept {
    const auto refuse = [&](const char* why) {
        if (reason) *reason = why;
        if (count) *count = 0;
        return false;
    };
    if (count) *count = 0;
    if (table == nullptr) return refuse("no shadow table");
    if (size < RVM_SHADOW_TABLE_HEADER) return refuse("shadow table header truncated");
    if (rvm_shadow_read_u32(table) != RVM_SHADOW_TABLE_MAGIC)
        return refuse("shadow table magic mismatch");
    if (rvm_shadow_read_u32(table + 4) != RVM_SHADOW_TABLE_VERSION)
        return refuse("shadow table version mismatch");
    const std::uint32_t records = rvm_shadow_read_u32(table + 8);
    if (rvm_shadow_read_u32(table + 12) != 0)
        return refuse("shadow table reserved word is not zero");
    if (records > RVM_SHADOW_TABLE_MAX)
        return refuse("shadow table holds too many records");
    if (size != rvm_shadow_table_bytes(records))
        return refuse("shadow table size does not match its count");

    std::uint32_t previous_end = 0;
    for (std::uint32_t i = 0; i < records; ++i) {
        const RvmShadowRecord record = rvm_shadow_record_from_bytes(
            table + RVM_SHADOW_TABLE_HEADER + i * RVM_SHADOW_TABLE_RECORD);
        if (record.begin_rva >= record.end_rva)
            return refuse("shadow record range does not ascend");
        if (record.end_rva > image_size)
            return refuse("shadow record leaves the published image");
        if (record.begin_rva < previous_end)
            return refuse("shadow records are unsorted or overlap");
        if ((record.unwind_rva & 3u) != 0)
            return refuse("unwind record is not 4-byte aligned");
        if (record.unwind_rva < 4 || record.unwind_rva >= image_size)
            return refuse("unwind record leaves the published image");
        previous_end = record.end_rva;
    }
    if (count) *count = records;
    if (reason) *reason = nullptr;
    return true;
}

inline bool rvm_shadow_table_find(const std::uint8_t* table, std::size_t size,
                                  std::uint32_t image_size, std::uint32_t guest_rva,
                                  std::uint32_t& index,
                                  const char** reason = nullptr) noexcept {
    std::uint32_t count = 0;
    if (!rvm_shadow_table_valid(table, size, image_size, &count, reason)) return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        const RvmShadowRecord record = rvm_shadow_record_from_bytes(
            table + RVM_SHADOW_TABLE_HEADER + i * RVM_SHADOW_TABLE_RECORD);
        if (guest_rva >= record.begin_rva && guest_rva < record.end_rva) {
            index = i;
            if (reason) *reason = nullptr;
            return true;
        }
    }
    if (reason) *reason = "no shadow record covers the fault address";
    return false;
}

// the map is a boundary list, not a decoder: an entry exists only where the rewriter
// emitted a record, so a hole is a resume the interpreter cannot take
inline bool rvm_shadow_resume_map_valid(const std::uint8_t* map, std::size_t size,
                                        std::uint32_t image_size,
                                        std::uint32_t* entries,
                                        std::uint32_t* records,
                                        const char** reason = nullptr) noexcept {
    const auto refuse = [&](const char* why) {
        if (reason) *reason = why;
        if (entries) *entries = 0;
        if (records) *records = 0;
        return false;
    };
    if (entries) *entries = 0;
    if (records) *records = 0;
    if (map == nullptr) return refuse("no shadow resume map");
    if (size < RVM_SHADOW_RESUME_HEADER)
        return refuse("shadow resume map header truncated");
    if (rvm_shadow_read_u32(map) != RVM_SHADOW_RESUME_MAGIC)
        return refuse("shadow resume map magic mismatch");
    if (rvm_shadow_read_u32(map + 4) != RVM_SHADOW_RESUME_VERSION)
        return refuse("shadow resume map version mismatch");
    const std::uint32_t count = rvm_shadow_read_u32(map + 8);
    const std::uint32_t instructions = rvm_shadow_read_u32(map + 12);
    if (count > RVM_SHADOW_RESUME_MAX)
        return refuse("shadow resume map holds too many entries");
    if (size != rvm_shadow_resume_bytes(count))
        return refuse("shadow resume map size does not match its count");
    if (count == 0) return refuse("shadow resume map is empty");
    if (instructions == 0) return refuse("shadow resume map names no instruction");

    std::uint32_t previous = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        const RvmShadowResumeEntry entry = rvm_shadow_resume_from_bytes(
            map + RVM_SHADOW_RESUME_HEADER + i * RVM_SHADOW_RESUME_ENTRY);
        if (entry.guest_rva >= image_size)
            return refuse("shadow resume entry leaves the published image");
        if (i != 0 && entry.guest_rva <= previous)
            return refuse("shadow resume entries are unsorted");
        if (entry.record >= instructions)
            return refuse("shadow resume entry leaves the bytecode stream");
        previous = entry.guest_rva;
    }
    if (entries) *entries = count;
    if (records) *records = instructions;
    if (reason) *reason = nullptr;
    return true;
}

// only a recorded address is a resume point: an address inside a translated instruction
// has no record of its own, so it is refused rather than rounded to a neighbour
inline bool rvm_shadow_resume_lookup(const std::uint8_t* map, std::size_t size,
                                    std::uint32_t image_size, std::uint32_t resume_rva,
                                    std::uint32_t& record,
                                    const char** reason = nullptr) noexcept {
    record = 0;
    std::uint32_t count = 0;
    if (!rvm_shadow_resume_map_valid(map, size, image_size, &count, nullptr, reason))
        return false;

    std::uint32_t low = 0;
    std::uint32_t high = count;
    while (low < high) {
        const std::uint32_t middle = low + (high - low) / 2;
        const RvmShadowResumeEntry entry = rvm_shadow_resume_from_bytes(
            map + RVM_SHADOW_RESUME_HEADER + middle * RVM_SHADOW_RESUME_ENTRY);
        if (entry.guest_rva == resume_rva) {
            record = entry.record;
            if (reason) *reason = nullptr;
            return true;
        }
        if (entry.guest_rva < resume_rva)
            low = middle + 1;
        else
            high = middle;
    }
    if (reason) *reason = "the resume address is not an instruction boundary";
    return false;
}

// the body holds the stubs jump, so an address inside it has no native instruction
inline bool rvm_shadow_resume_inside_body(const RvmContext* ctx,
                                          std::uint32_t guest_rva) noexcept {
    if (!ctx || ctx->native_coverage == nullptr || ctx->native_coverage_size == 0)
        return false;
    const std::uint64_t coverage =
        reinterpret_cast<std::uint64_t>(ctx->native_coverage);
    if (coverage < ctx->image_base) return false;
    const std::uint64_t begin = coverage - ctx->image_base;
    return guest_rva >= begin &&
           static_cast<std::uint64_t>(guest_rva) - begin < ctx->native_coverage_size;
}

// point the interpreter at the record the published map names for this address
inline bool rvm_shadow_resume_stage(RvmContext* ctx, std::uint32_t guest_rva,
                                    const char** reason = nullptr) noexcept {
    const auto refuse = [&](const char* why) {
        if (reason) *reason = why;
        return false;
    };
    if (!ctx || ctx->shadow_resume == nullptr || ctx->shadow_resume_entries == 0)
        return refuse("the region published no shadow resume map");

    const std::size_t size = rvm_shadow_resume_bytes(
        static_cast<std::uint32_t>(ctx->shadow_resume_entries));
    std::uint32_t record = 0;
    if (!rvm_shadow_resume_lookup(ctx->shadow_resume, size,
                                 static_cast<std::uint32_t>(ctx->image_size),
                                 guest_rva, record, reason))
        return false;
    if (record >= ctx->shadow_resume_records)
        return refuse("the resume record leaves the published stream");

    const std::uint64_t offset = RVM_BYTECODE_HEADER_BYTES +
        static_cast<std::uint64_t>(record) * sizeof(RvmInstruction);
    if (ctx->bc_size == 0 || offset >= ctx->bc_size ||
        ctx->bc_size - offset < sizeof(RvmInstruction))
        return refuse("the resume record leaves the bytecode stream");
    ctx->vip = static_cast<std::size_t>(offset);
    ctx->fault_code = RvmFaultCode::ShadowResumed;
    if (reason) *reason = nullptr;
    return true;
}

// what delivery does with a handler that answered continue-execution: a resume inside
// the body becomes a record, an address outside it stays a native transfer
inline bool rvm_shadow_resume_requested(RvmContext* ctx,
                                        std::uint64_t resume_address) noexcept {
    if (!ctx || ctx->image_base == 0 || ctx->image_size == 0) return false;
    if (resume_address < ctx->image_base) return false;
    const std::uint64_t offset = resume_address - ctx->image_base;
    if (offset >= ctx->image_size) return false;
    const std::uint32_t resume_rva = static_cast<std::uint32_t>(offset);
    if (!rvm_shadow_resume_inside_body(ctx, resume_rva)) return false;
    const char* why = nullptr;
    if (!rvm_shadow_resume_stage(ctx, resume_rva, &why)) {
        ctx->fault_code = RvmFaultCode::ShadowResumeRefused;
        return false;
    }
    return true;
}

// TODO: build the CONTEXT, call the handler through RtlVirtualUnwind and
// RtlRestoreContext, then adopt the registers it leaves, needs windows.h
inline bool rvm_shadow_deliver_fault(RvmContext* ctx, std::uint32_t exception_code) noexcept {
    (void)exception_code;
    if (!ctx || ctx->shadow_table == nullptr || ctx->shadow_table_records == 0)
        return false;
    rvm_set_fault(ctx, RvmFaultCode::ShadowHandlerRefused);
    return false;
}

// a refused translated access is the one guest exception the VM raises itself
inline void rvm_shadow_refused_access(RvmContext* ctx) noexcept {
    if (!ctx) return;
    if (ctx->shadow_table == nullptr || ctx->shadow_table_records == 0) {
        rvm_set_fault(ctx, RvmFaultCode::ShadowHandlerMissing);
        return;
    }
    if (!rvm_shadow_deliver_fault(ctx, RVM_SHADOW_EXCEPTION_ACCESS_VIOLATION))
        rvm_set_fault(ctx, RvmFaultCode::ShadowHandlerRefused);
}

// Memory operands
inline bool vm_read_mem(RvmContext* ctx, const RvmInstruction& insn,
                        std::uint64_t& value) noexcept {
    if (!ctx) return false;
    const std::uint64_t addr = rvm_effective_address(ctx, insn.src, insn.imm32);
    const int width = rvm_operand_width(insn.flags) / 8;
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
    const int width = rvm_operand_width(insn.flags) / 8;
    if (!rvm_memory_access_allowed(ctx, addr, static_cast<std::uint64_t>(width), true)) {
        rvm_shadow_refused_access(ctx);
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), &value, static_cast<std::size_t>(width));
    return true;
}

// Memory access at an explicit base register, for the read-modify-write ops
inline bool vm_read_mem_at(RvmContext* ctx, std::uint8_t base_reg,
                           std::int32_t disp, std::uint8_t size_flag,
                           std::uint64_t& value) noexcept {
    if (!ctx || base_reg >= RVM_REG_COUNT) return false;
    const std::uint64_t addr = rvm_effective_address(ctx, base_reg, disp);
    const std::uint64_t width = static_cast<std::uint64_t>(
        rvm_operand_width(size_flag) / 8);
    if (!rvm_memory_access_allowed(ctx, addr, width, false)) {
        rvm_shadow_refused_access(ctx);
        return false;
    }
    value = 0;
    std::memcpy(&value, reinterpret_cast<const void*>(addr),
                static_cast<std::size_t>(width));
    return true;
}

inline bool vm_write_mem_at(RvmContext* ctx, std::uint8_t base_reg,
                            std::int32_t disp, std::uint8_t size_flag,
                            std::uint64_t value) noexcept {
    if (!ctx || base_reg >= RVM_REG_COUNT) return false;
    const std::uint64_t addr = rvm_effective_address(ctx, base_reg, disp);
    const std::uint64_t width = static_cast<std::uint64_t>(
        rvm_operand_width(size_flag) / 8);
    if (!rvm_memory_access_allowed(ctx, addr, width, true)) {
        rvm_shadow_refused_access(ctx);
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), &value,
                static_cast<std::size_t>(width));
    return true;
}

inline constexpr std::uint64_t RVM_DEFAULT_STEP_BUDGET = 1ULL << 24;

inline bool rvm_signed_mul_overflow(std::uint64_t a, std::uint64_t b,
                                    std::uint8_t size_flag) noexcept {
    const int width = rvm_operand_width(size_flag);
    const std::uint64_t mask = rvm_size_mask(size_flag);
    const std::uint64_t sign = rvm_size_sign_mask(size_flag);
    auto sign_extend = [mask, sign](std::uint64_t value) noexcept -> std::int64_t {
        value &= mask;
        if ((value & sign) != 0) value |= ~mask;
        return static_cast<std::int64_t>(value);
    };
    const std::int64_t sa = sign_extend(a);
    const std::int64_t sb = sign_extend(b);
    if (width < 64) {
        const std::int64_t product = sa * sb;
        const std::int64_t min_value = -(INT64_C(1) << (width - 1));
        const std::int64_t max_value = (INT64_C(1) << (width - 1)) - 1;
        return product < min_value || product > max_value;
    }
#if defined(_MSC_VER) && defined(_M_X64)
    std::int64_t high = 0;
    const std::int64_t low = _mul128(sa, sb, &high);
    return high != (low < 0 ? -1 : 0);
#else
    const __int128 product = static_cast<__int128>(sa) *
                             static_cast<__int128>(sb);
    return product < static_cast<__int128>(INT64_MIN) ||
           product > static_cast<__int128>(INT64_MAX);
#endif
}

inline std::uint64_t rvm_execute_body(RvmContext* ctx) {
    constexpr std::size_t kInsn = sizeof(RvmInstruction);
    // a staged resume is spent as soon as the interpreter runs again
    if (ctx->fault_code == RvmFaultCode::ShadowResumed)
        ctx->fault_code = RvmFaultCode::None;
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
        const bool lea_base_none = insn.opcode == RVM_LEA &&
                                   insn.src == RVM_REG_NONE;
        if (insn.dst >= RVM_REG_COUNT ||
            (insn.src >= RVM_REG_COUNT && !lea_base_none)) {
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        }
        const std::uint64_t mask = rvm_size_mask(insn.flags);
        const int width = rvm_operand_width(insn.flags);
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
            ctx->vreg[insn.dst] = (insn.flags & RVM_F_IMM64) != 0
                ? value
                : rvm_apply_size_result(ctx->vreg[insn.dst], value, insn.flags);
            break;
        }
        case RVM_MOV_RM: {
            std::uint64_t value = 0;
            if (!vm_read_mem(ctx, insn, value)) return rvm_finish(ctx);
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], value, insn.flags);
            break;
        }
        case RVM_MOV_MR:
            if (!vm_write_mem(ctx, insn, ctx->vreg[insn.src]))
                return rvm_finish(ctx);
            break;
        case RVM_MOV_RF:
            ctx->vreg[insn.dst] = ctx->vflags;
            break;
        case RVM_MOV_FR:
            ctx->vflags = ctx->vreg[insn.src];
            break;
        case RVM_ADD: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t b = ctx->vreg[insn.src];
            const std::uint64_t result = a + b;
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_add_flags(ctx, a, b, result, insn.flags);
            break;
        }
        case RVM_SUB: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t b = ctx->vreg[insn.src];
            const std::uint64_t result = a - b;
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_sub_flags(ctx, a, b, result, insn.flags);
            break;
        }
        case RVM_MUL: {
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const std::uint64_t b = ctx->vreg[insn.src] & mask;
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
                const unsigned __int128 product =
                    static_cast<unsigned __int128>(a) * b;
                cf_of = static_cast<std::uint64_t>(product >> 64) != 0;
#endif
            } else {
                cf_of = (result & ~mask) != 0;
            }
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            set_arithmetic_flags(ctx, result, cf_of, cf_of, insn.flags);
            break;
        }
        case RVM_DIV: {
            const std::uint64_t divisor = ctx->vreg[insn.src] & mask;
            if (divisor == 0) {
                rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
                return rvm_finish(ctx);
            }
            const std::uint64_t result =
                (ctx->vreg[insn.dst] & mask) / divisor;
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            // x86 DIV leaves the flags undefined; do not touch vflags
            break;
        }
        case RVM_MOD: {
            const std::uint64_t divisor = ctx->vreg[insn.src] & mask;
            if (divisor == 0) {
                rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
                return rvm_finish(ctx);
            }
            const std::uint64_t result =
                (ctx->vreg[insn.dst] & mask) % divisor;
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            // x86 DIV leaves the flags undefined; do not touch vflags
            break;
        }
        case RVM_AND: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t result = a & ctx->vreg[insn.src];
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_logical_flags(ctx, result, insn.flags);
            break;
        }
        case RVM_OR: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t result = a | ctx->vreg[insn.src];
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_logical_flags(ctx, result, insn.flags);
            break;
        }
        case RVM_XOR: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t result = a ^ ctx->vreg[insn.src];
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_logical_flags(ctx, result, insn.flags);
            break;
        }
        case RVM_SHL: {
            const std::uint64_t count_mask = (width == 64) ? 63u : 31u;
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const std::uint64_t shift = ctx->vreg[insn.src] & count_mask;
            if (shift == 0) break;
            std::uint64_t result = a;
            bool cf = false;
            if (shift < static_cast<std::uint64_t>(width)) {
                result = (a << shift) & mask;
                cf = ((a >> (width - static_cast<int>(shift))) & 1) != 0;
            } else {
                result = 0;
                cf = false;
            }
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            set_shift_flags(ctx, result, cf, insn.flags);
            break;
        }
        case RVM_SHR: {
            const std::uint64_t count_mask = (width == 64) ? 63u : 31u;
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const std::uint64_t shift = ctx->vreg[insn.src] & count_mask;
            if (shift == 0) break;
            std::uint64_t result = a;
            bool cf = false;
            if (shift < static_cast<std::uint64_t>(width)) {
                result = a >> shift;
                cf = ((a >> (static_cast<int>(shift) - 1)) & 1) != 0;
            } else {
                result = 0;
                cf = false;
            }
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            set_shift_flags(ctx, result, cf, insn.flags);
            break;
        }
        case RVM_SAR: {
            const std::uint64_t count_mask = (width == 64) ? 63u : 31u;
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const bool sign_bit = ((a >> (width - 1)) & 1) != 0;
            const std::uint64_t shift = ctx->vreg[insn.src] & count_mask;
            if (shift == 0) break;
            std::uint64_t result = a;
            bool cf = false;
            if (shift < static_cast<std::uint64_t>(width)) {
                const std::uint64_t fill = sign_bit ? mask : 0;
                result = ((a >> shift) |
                          (fill << (width - static_cast<int>(shift)))) & mask;
                cf = ((a >> (static_cast<int>(shift) - 1)) & 1) != 0;
            } else {
                result = sign_bit ? mask : 0;
                cf = false;
            }
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            set_shift_flags(ctx, result, cf, insn.flags);
            break;
        }
        case RVM_ROL: {
            const std::uint64_t count_mask =
                (width == 64) ? 63u : static_cast<std::uint64_t>(width - 1);
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const std::uint64_t shift =
                (ctx->vreg[insn.src] & count_mask) % width;
            const std::uint64_t result = shift != 0
                ? ((a << shift) | (a >> (width - static_cast<int>(shift)))) & mask
                : a;
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            if (shift != 0) {
                const bool cf = (result & 1) != 0;
                bool of = false;
                if (shift == 1) {
                    const bool msb =
                        (result & rvm_size_sign_mask(insn.flags)) != 0;
                    of = cf != msb;
                }
                set_arithmetic_flags(ctx, result, cf, of, insn.flags);
            }
            break;
        }
        case RVM_ROR: {
            const std::uint64_t count_mask =
                (width == 64) ? 63u : static_cast<std::uint64_t>(width - 1);
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const std::uint64_t shift =
                (ctx->vreg[insn.src] & count_mask) % width;
            const std::uint64_t result = shift != 0
                ? ((a >> shift) | (a << (width - static_cast<int>(shift)))) & mask
                : a;
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            if (shift != 0) {
                const bool cf = ((result >> (width - 1)) & 1) != 0;
                bool of = false;
                if (shift == 1) {
                    const bool msb = ((result >> (width - 1)) & 1) != 0;
                    const bool next = ((result >> (width - 2)) & 1) != 0;
                    of = msb != next;
                }
                set_arithmetic_flags(ctx, result, cf, of, insn.flags);
            }
            break;
        }
        case RVM_NEG: {
            const std::uint64_t a = ctx->vreg[insn.dst] & mask;
            const std::uint64_t result = (~a + 1) & mask;
            const bool overflow = a == rvm_size_sign_mask(insn.flags);
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            set_arithmetic_flags(ctx, result, a != 0, overflow, insn.flags);
            break;
        }
        case RVM_NOT: {
            const std::uint64_t result = ~ctx->vreg[insn.dst];
            ctx->vreg[insn.dst] = rvm_apply_size_result(
                ctx->vreg[insn.dst], result, insn.flags);
            // x86 NOT does not affect the flags
            break;
        }
        case RVM_INC: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t result = a + 1;
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_inc_flags(ctx, a, 1, result, insn.flags);
            break;
        }
        case RVM_DEC: {
            const std::uint64_t a = ctx->vreg[insn.dst];
            const std::uint64_t result = a - 1;
            ctx->vreg[insn.dst] = rvm_apply_size_result(a, result, insn.flags);
            set_dec_flags(ctx, a, 1, result, insn.flags);
            break;
        }
        case RVM_CMP:
            set_sub_flags(ctx, ctx->vreg[insn.dst], ctx->vreg[insn.src],
                          ctx->vreg[insn.dst] - ctx->vreg[insn.src], insn.flags);
            break;
        case RVM_TEST:
            set_logical_flags(ctx, ctx->vreg[insn.dst] & ctx->vreg[insn.src],
                              insn.flags);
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
        case RVM_JB:
        case RVM_JNB:
        case RVM_JA:
        case RVM_JNA:
        case RVM_JL:
        case RVM_JGE:
        case RVM_JG:
        case RVM_JLE:
        case RVM_CALL: {
            if (rvm_branch_taken(ctx->vflags, insn.opcode)) {
                const std::int64_t target =
                    static_cast<std::int64_t>(ctx->vip) + insn.imm32;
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
        case RVM_LEA: {
            const std::uint64_t base = lea_base_none
                ? ctx->image_base : ctx->vreg[insn.src];
            const std::uint64_t disp = lea_base_none
                ? static_cast<std::uint64_t>(static_cast<std::uint32_t>(insn.imm32))
                : static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm32));
            ctx->vreg[insn.dst] = base + disp;
            break;
        }
        case RVM_TRAP:
            ctx->result = 0xDEAD0000DEAD0000ULL;
            return ctx->result;
        case RVM_NATIVE_CALL:
            rvm_set_fault(ctx, RvmFaultCode::NativeCallDenied);
            return rvm_finish(ctx);
        case RVM_MOVSXD: {
            const std::int32_t value = static_cast<std::int32_t>(
                static_cast<std::uint32_t>(ctx->vreg[insn.src]));
            ctx->vreg[insn.dst] = static_cast<std::uint64_t>(
                static_cast<std::int64_t>(value));
            break;
        }
        case RVM_CWDE: {
            const std::uint64_t acc = ctx->vreg[RVM_R0];
            switch (insn.flags & RVM_F_SIZEMSK) {
            case RVM_F_SIZE1: {
                const std::int16_t value = static_cast<std::int16_t>(
                    static_cast<std::int8_t>(acc & 0xFFu));
                ctx->vreg[RVM_R0] = (acc & ~0xFFFFULL) |
                    (static_cast<std::uint64_t>(value) & 0xFFFFu);
                break;
            }
            case RVM_F_SIZE2: {
                const std::int32_t value = static_cast<std::int32_t>(
                    static_cast<std::int16_t>(acc & 0xFFFFu));
                ctx->vreg[RVM_R0] = static_cast<std::uint64_t>(value) &
                    0xFFFFFFFFULL;
                break;
            }
            default: {
                const std::int64_t value = static_cast<std::int64_t>(
                    static_cast<std::int32_t>(acc & 0xFFFFFFFFu));
                ctx->vreg[RVM_R0] = static_cast<std::uint64_t>(value);
                break;
            }
            }
            break;
        }
        case RVM_CQO: {
            const std::uint64_t acc = ctx->vreg[RVM_R0];
            switch (insn.flags & RVM_F_SIZEMSK) {
            case RVM_F_SIZE1:
                ctx->vreg[RVM_R2] = (ctx->vreg[RVM_R2] & ~0xFFFFULL) |
                    ((acc & 0x8000u) != 0 ? 0xFFFFu : 0u);
                break;
            case RVM_F_SIZE2:
                ctx->vreg[RVM_R2] = (acc & 0x80000000u) != 0
                    ? 0xFFFFFFFFULL : 0u;
                break;
            default:
                ctx->vreg[RVM_R2] = static_cast<std::int64_t>(acc) < 0
                    ? ~0ULL : 0u;
                break;
            }
            break;
        }
        case RVM_ADD_MR:
        case RVM_SUB_MR:
        case RVM_AND_MR:
        case RVM_OR_MR:
        case RVM_XOR_MR:
        case RVM_INC_MR:
        case RVM_DEC_MR:
        case RVM_CMP_MR:
        case RVM_TEST_MR: {
            std::uint64_t mem_value = 0;
            if (!vm_read_mem_at(ctx, insn.dst, insn.imm32, insn.flags,
                                mem_value))
                return rvm_finish(ctx);
            const std::uint64_t src = ctx->vreg[insn.src];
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
            case RVM_ADD_MR:
                set_add_flags(ctx, mem_value, src, result, insn.flags);
                break;
            case RVM_SUB_MR:
            case RVM_CMP_MR:
                set_sub_flags(ctx, mem_value, src, result, insn.flags);
                break;
            case RVM_AND_MR:
            case RVM_OR_MR:
            case RVM_XOR_MR:
            case RVM_TEST_MR:
                set_logical_flags(ctx, result, insn.flags);
                break;
            case RVM_INC_MR:
                set_inc_flags(ctx, mem_value, 1, result, insn.flags);
                break;
            case RVM_DEC_MR:
                set_dec_flags(ctx, mem_value, 1, result, insn.flags);
                break;
            default:
                break;
            }
            if (insn.opcode != RVM_CMP_MR && insn.opcode != RVM_TEST_MR) {
                if (!vm_write_mem_at(ctx, insn.dst, insn.imm32, insn.flags,
                                     result))
                    return rvm_finish(ctx);
            }
            break;
        }
        case RVM_ESCAPE:
            rvm_set_fault(ctx, RvmFaultCode::EscapeDenied);
            return rvm_finish(ctx);
        case RVM_AES_GCM_DECRYPT:
        case RVM_HMAC_SHA256:
        case RVM_CHECK:
        case RVM_SIMD:
            // TODO: crypto requests, in stream checks, simd handlers
            rvm_set_fault(ctx, RvmFaultCode::InvalidBytecode);
            return rvm_finish(ctx);
        case RVM_HALT:
            return rvm_finish(ctx);
        default:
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
    std::uint64_t result = rvm_execute_body(ctx);
    // a guest handler that named an address inside the region continues here
    for (std::uint32_t resumed = 0;
         ctx && ctx->fault_code == RvmFaultCode::ShadowResumed; ++resumed) {
        if (resumed >= RVM_SHADOW_RESUME_LIMIT) {
            ctx->fault_code = RvmFaultCode::ShadowResumeRefused;
            result = rvm_finish(ctx);
            break;
        }
        result = rvm_execute_body(ctx);
    }
    return result;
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

#if defined(_WIN32)
namespace detail {

// per-tag tls slot, constant-init so first use works in a mapped image
template <unsigned Tag>
inline DWORD rvm_tls_index() noexcept {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
    DWORD current = slot.load(std::memory_order_acquire);
    if (current != TLS_OUT_OF_INDEXES) return current;
    const DWORD fresh = ::TlsAlloc();
    if (fresh == TLS_OUT_OF_INDEXES) return TLS_OUT_OF_INDEXES;
    if (slot.compare_exchange_strong(current, fresh, std::memory_order_acq_rel))
        return fresh;
    ::TlsFree(fresh);   // another thread installed its index first; use the winner's
    return current;
}

template <typename T>
inline std::uintptr_t rvm_tls_bits(T value) noexcept {
    if constexpr (std::is_pointer<T>::value)
        return reinterpret_cast<std::uintptr_t>(value);
    else
        return static_cast<std::uintptr_t>(value);
}

template <typename T>
inline T rvm_tls_value(std::uintptr_t bits) noexcept {
    if constexpr (std::is_pointer<T>::value)
        return reinterpret_cast<T>(bits);
    else
        return static_cast<T>(bits);
}

template <unsigned Tag, typename T>
struct RvmThreadValue {
    static T load() noexcept {
        const DWORD slot = rvm_tls_index<Tag>();
        if (slot == TLS_OUT_OF_INDEXES) return T{};
        return rvm_tls_value<T>(
            reinterpret_cast<std::uintptr_t>(::TlsGetValue(slot)));
    }
    static void store(T value) noexcept {
        const DWORD slot = rvm_tls_index<Tag>();
        if (slot != TLS_OUT_OF_INDEXES)
            ::TlsSetValue(slot, reinterpret_cast<void*>(rvm_tls_bits(value)));
    }
};

}  // namespace detail
#endif

// run a bytecode blob with a leash, the leash is the whole point
inline uint64_t rvm_run_bounded(const uint8_t* bytecode, size_t bc_size, const uint64_t* args, size_t nargs, const void* memory, size_t memory_size) noexcept {
#if defined(AEGISVM_PRODUCTION)
    (void)bytecode;
    (void)bc_size;
    (void)args;
    (void)nargs;
    (void)memory;
    (void)memory_size;
    return RVM_UNSUPPORTED_PRODUCTION_PATH_RESULT;
#else
    RvmContext ctx{};
    ctx.bytecode = bytecode;
    ctx.bc_size = bc_size;
    ctx.memory_base = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(memory));
    ctx.memory_size = memory_size;
    for (size_t i = 0; args && i < nargs && i < 16; i++)
        ctx.vreg[i] = args[i];
    return rvm_execute(&ctx);
#endif
}

// TODO: SIMD sub forms, AES-GCM and HMAC requests, escape spans
// TODO: native call validation, allowlist checks, argument marshalling
// TODO: paged bytecode reader and the per-page key chain
// TODO: environment cadence checks and the debug signal callback
// TODO: state slot keys, so the register file is not plaintext at rest

}  // namespace rvm

extern "C" uint64_t RvmExecutePtr(rvm::RvmContext* ctx);
extern "C" uint64_t RvmExecutePtrHardened(rvm::RvmContext* ctx);
extern "C" uint64_t RvmExecuteProfilePtr(rvm::RvmContext* ctx, std::uint32_t profile, bool hardened);
