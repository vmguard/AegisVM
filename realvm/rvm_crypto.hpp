#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace rvm::crypto {

    inline constexpr std::size_t kAesKeySeedBytes = 16;
    inline constexpr std::size_t kAesKeyBytes = 32;
    inline constexpr std::size_t kBuildSeedBytes = 32;
    inline constexpr std::size_t kGcmNonceBytes = 12;
    inline constexpr std::size_t kGcmTagBytes = 16;
    inline constexpr std::size_t kEscapeDigestBytes = 32;
    inline constexpr std::size_t kNativeDigestBytes = 32;
    inline constexpr std::size_t kPagedChainBytes = kGcmTagBytes;

    // the compiler is not our friend here, would delete the plain memset
    inline void secure_wipe(void* data, std::size_t size) noexcept {
        if (data == nullptr || size == 0) return;
        volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(data);
        while (size-- != 0) *bytes++ = 0;
    }

    inline bool random_bytes(std::uint8_t* out, std::size_t size) noexcept {
        if (out == nullptr || size == 0) return true;
        return BCryptGenRandom(nullptr, out, static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
    }

    // sha 256 of one buffer into 32 bytes
    // better practice is to not rely on external libs for crypto, will probably hand roll this later.
    inline bool sha256(const void* data, std::size_t size, std::uint8_t* out) noexcept {
        if (out == nullptr || (data == nullptr && size != 0)) return false;
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        BCRYPT_HASH_HANDLE hash = nullptr;
        std::uint8_t digest[32] = {};
        bool ok = false;
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0) {
            if (BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
                PUCHAR input = const_cast<PUCHAR>(static_cast<const std::uint8_t*>(data));
                if (BCryptHashData(hash, input, static_cast<ULONG>(size), 0) >= 0 &&
                    BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0) {
                    std::memcpy(out, digest, sizeof(digest));
                    ok = true;
                }
                BCryptDestroyHash(hash);
            }
            BCryptCloseAlgorithmProvider(algorithm, 0);
        }
        secure_wipe(digest, sizeof(digest));
        return ok;
    }

    template <std::size_t N>
    inline bool sha256(const void* data, std::size_t size, std::array<std::uint8_t, N>& out) noexcept {
        static_assert(N == kEscapeDigestBytes, "sha256 output must be 32 bytes");
        return sha256(data, size, out.data());
    }


}  // namespace rvm::crypto