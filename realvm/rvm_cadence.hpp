#pragma once

#include <cstddef>
#include <cstdint>

namespace rvm {

inline constexpr uint32_t RVM_CADENCE_MIN_INTERVAL = 101;
inline constexpr uint32_t RVM_CADENCE_MAX_INTERVAL = 251;

// a hash function i wrote in one sitting, godspeed to whoever tests it
inline uint64_t rvm_cadence_hash(const uint8_t* key, std::size_t size) noexcept {
    uint64_t x = 0x9E3779B97F4A7C15ULL;
    for (std::size_t i = 0; i < size; ++i) {
        x ^= static_cast<uint64_t>(key[i]) + 0x9E3779B97F4A7C15ULL + (x << 6) + (x >> 2);
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
    }
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

inline uint32_t rvm_cadence_interval(uint64_t hash) noexcept {
    constexpr uint32_t kSteps = (RVM_CADENCE_MAX_INTERVAL - RVM_CADENCE_MIN_INTERVAL) / 2 + 1;
    return RVM_CADENCE_MIN_INTERVAL + 2u * static_cast<uint32_t>(hash % kSteps);
}

inline uint32_t rvm_cadence_phase(uint64_t hash, uint32_t interval) noexcept {
    if (interval == 0) return 0;
    return static_cast<uint32_t>((hash >> 32) % interval);
}

struct RvmCadence {
    uint32_t interval;
    uint32_t phase;
};

inline RvmCadence rvm_cadence_from_key(const uint8_t* key, std::size_t size) noexcept {
    const uint64_t hash = rvm_cadence_hash(key, size);
    const uint32_t interval = rvm_cadence_interval(hash);
    return RvmCadence{interval, rvm_cadence_phase(hash, interval)};
}

}  // namespace rvm
