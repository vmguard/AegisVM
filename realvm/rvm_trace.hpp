#pragma once

#include "rvm_isa.hpp"

#if defined(RVM_TRACE)
#include "rvm_runtime.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace rvm {
namespace trace {

inline FILE*& sink() noexcept {
    static FILE* file = nullptr;
    return file;
}

inline bool begin(const char* path) noexcept {
    if (!path) return false;
    if (sink()) {
        std::fclose(sink());
        sink() = nullptr;
    }
    sink() = std::fopen(path, "wb");
    return sink() != nullptr;
}

inline void end() noexcept {
    if (sink()) {
        std::fclose(sink());
        sink() = nullptr;
    }
}

// one json line per step, do not open this on a full region
inline void record(const RvmContext* ctx, std::size_t code_start, const RvmInstruction* insn, std::uint8_t logical) noexcept {
    FILE* out = sink();
    if (!out || !ctx || !insn) return;
    const std::size_t index = ctx->vip >= code_start ? (ctx->vip - code_start) / sizeof(RvmInstruction) : 0;
    std::fprintf(out,
        "{\"index\":%zu,\"vip\":%zu,\"physical\":%u,\"logical\":%u,"
        "\"dst\":%u,\"src\":%u,\"flags\":%u,\"imm32\":%d,"
        "\"side\":%llu,\"vflags\":%llu}\n",
        index, ctx->vip,
        static_cast<unsigned>(insn->opcode), static_cast<unsigned>(logical),
        static_cast<unsigned>(insn->dst), static_cast<unsigned>(insn->src),
        static_cast<unsigned>(insn->flags), insn->imm32,
        static_cast<unsigned long long>(ctx->side_channel),
        // report the guest's flags
        static_cast<unsigned long long>(rvm_state_unlock(ctx->vflags, rvm_step_state_key(ctx->state_keys[1], rvm_step_key_read(ctx), 1, 0))));
}

}  // namespace trace
}  // namespace rvm

#endif
