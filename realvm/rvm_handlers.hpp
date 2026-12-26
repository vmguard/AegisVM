#pragma once

#include "rvm_ops.hpp"

#include <cstddef>
#include <cstdint>

namespace rvm {

    enum class RvmHandlerStatus : uint8_t { Ok, Branch, Bad, Stop };

    struct RvmThreadState {
        RvmContext* ctx = nullptr;
        RvmInstruction insn{};
        uint8_t opcode = 0;
    };

    using RvmHandlerFn = RvmHandlerStatus(*)(RvmThreadState&);

    // placeholder
    inline RvmHandlerStatus handler_placeholder(RvmThreadState& state) {
        if (state.ctx == nullptr) return RvmHandlerStatus::Bad;
        return RvmHandlerStatus::Ok;
    }

    inline RvmHandlerFn kRvmHandlers[] = { handler_placeholder };
    inline constexpr std::size_t kRvmHandlerCount = sizeof(kRvmHandlers) / sizeof(kRvmHandlers[0]);

    inline bool rvm_handler_index(std::uint8_t opcode, std::size_t& index) noexcept {
        index = opcode;
        return index < kRvmHandlerCount;
    }

    inline unsigned rvm_handler_variant(std::uint32_t seed, std::uint8_t opcode) noexcept {
        return (rvm_opcode_position_seed(seed, opcode) ^ opcode) & 7u;
    }

    inline unsigned rvm_handler_clone(std::uint32_t seed, std::size_t index) noexcept {
        return rvm_opcode_position_seed(seed, index) & 7u;
    }


}  // namespace rvm