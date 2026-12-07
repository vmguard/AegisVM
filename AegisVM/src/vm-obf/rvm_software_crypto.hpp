#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace rvm::softcrypto {

inline constexpr std::size_t kAes256KeyBytes = 32;
inline constexpr std::size_t kAes256RoundKeys = 240;
inline constexpr std::size_t kAesBlockBytes = 16;
inline constexpr std::size_t kGcmNonceBytes = 12;
inline constexpr std::size_t kGcmTagBytes = 16;
inline constexpr std::size_t kSha256Bytes = 32;
inline constexpr std::size_t kHmacBlockBytes = 64;

#pragma pack(push, 1)
struct AesGcmDecryptRequest {
    std::uint64_t key;
    std::uint64_t nonce; 
    std::uint64_t ciphertext;    
    std::uint64_t aad;
    std::uint64_t tag;
    std::uint64_t output; 
    std::uint32_t ciphertext_size;
    std::uint32_t aad_size;
};

struct HmacSha256Request {
    std::uint64_t key;
    std::uint64_t data;  
    std::uint64_t output;
    std::uint32_t key_size;
    std::uint32_t data_size;
};
#pragma pack(pop)

static_assert(sizeof(AesGcmDecryptRequest) == 56,
              "AES-GCM request layout changed");
static_assert(sizeof(HmacSha256Request) == 32,
              "HMAC request layout changed");

inline void secure_wipe(void* memory, std::size_t size) noexcept {
    if (!memory || size == 0) return;
    volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(memory);
    while (size-- != 0) *bytes++ = 0;
}

// AES-256

inline constexpr std::uint8_t kSbox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B,
    0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26,
    0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2,
    0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
    0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED,
    0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F,
    0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
    0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC,
    0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14,
    0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
    0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D,
    0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F,
    0x4B, 0xBD, 0x8B, 0x8A, 0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
    0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F,
    0xB0, 0x54, 0xBB, 0x16,
}; // Then quantum computer comes and lasers all 256 bit encryption with laser eyes

inline std::uint8_t xtime(std::uint8_t value) noexcept {
    return static_cast<std::uint8_t>((value << 1) ^
        (0x1Bu & static_cast<std::uint8_t>(-(value >> 7))));
}

inline void aes256_expand_key(const std::uint8_t key[kAes256KeyBytes],
                              std::uint8_t round_keys[kAes256RoundKeys]) noexcept {
    std::memcpy(round_keys, key, kAes256KeyBytes);
    std::uint8_t rcon = 1;
    for (unsigned word = 8; word < 60; ++word) {
        std::uint8_t temp[4];
        std::memcpy(temp, round_keys + (word - 1) * 4, 4);
        if (word % 8 == 0) {
            const std::uint8_t first = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = first;
            for (unsigned i = 0; i < 4; ++i) temp[i] = kSbox[temp[i]];
            temp[0] ^= rcon;
            rcon = xtime(rcon);
        } else if (word % 8 == 4) {
            for (unsigned i = 0; i < 4; ++i) temp[i] = kSbox[temp[i]];
        }
        for (unsigned i = 0; i < 4; ++i)
            round_keys[word * 4 + i] =
                round_keys[(word - 8) * 4 + i] ^ temp[i];
    }
}

inline void aes256_encrypt_block(
    const std::uint8_t round_keys[kAes256RoundKeys],
    const std::uint8_t input[kAesBlockBytes],
    std::uint8_t output[kAesBlockBytes]) noexcept {
    std::uint8_t state[16];
    std::memcpy(state, input, 16);

    auto add_round_key = [&](const std::uint8_t* rk) {
        for (unsigned i = 0; i < 16; ++i) state[i] ^= rk[i];
    };

    add_round_key(round_keys);
    for (unsigned round = 1; round < 14; ++round) {
        for (unsigned i = 0; i < 16; ++i) state[i] = kSbox[state[i]];

        std::uint8_t shifted[16];
        for (unsigned column = 0; column < 4; ++column) {
            for (unsigned row = 0; row < 4; ++row)
                shifted[row + column * 4] =
                    state[row + ((column + row) & 3u) * 4];
        }
        std::memcpy(state, shifted, 16);

        for (unsigned column = 0; column < 4; ++column) {
            std::uint8_t* c = state + column * 4;
            const std::uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
            c[0] = static_cast<std::uint8_t>(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
            c[1] = static_cast<std::uint8_t>(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
            c[2] = static_cast<std::uint8_t>(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
            c[3] = static_cast<std::uint8_t>((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
        }

        add_round_key(round_keys + round * 16);
    }

    for (unsigned i = 0; i < 16; ++i) state[i] = kSbox[state[i]];
    std::uint8_t shifted[16];
    for (unsigned column = 0; column < 4; ++column) {
        for (unsigned row = 0; row < 4; ++row)
            shifted[row + column * 4] =
                state[row + ((column + row) & 3u) * 4];
    }
    std::memcpy(state, shifted, 16);
    add_round_key(round_keys + 14 * 16);
    std::memcpy(output, state, 16);
}

// GHASH / GCM

struct U128 {
    std::uint64_t high;
    std::uint64_t low;
};

inline std::uint64_t load_be64(const std::uint8_t* bytes) noexcept {
    return (static_cast<std::uint64_t>(bytes[0]) << 56) |
           (static_cast<std::uint64_t>(bytes[1]) << 48) |
           (static_cast<std::uint64_t>(bytes[2]) << 40) |
           (static_cast<std::uint64_t>(bytes[3]) << 32) |
           (static_cast<std::uint64_t>(bytes[4]) << 24) |
           (static_cast<std::uint64_t>(bytes[5]) << 16) |
           (static_cast<std::uint64_t>(bytes[6]) << 8) |
           static_cast<std::uint64_t>(bytes[7]);
}

inline void store_be64(std::uint8_t* bytes, std::uint64_t value) noexcept {
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = static_cast<std::uint8_t>(value >> (56 - i * 8));
}

inline U128 load_u128(const std::uint8_t* bytes) noexcept {
    return U128{load_be64(bytes), load_be64(bytes + 8)};
}

inline void store_u128(std::uint8_t* bytes, U128 value) noexcept {
    store_be64(bytes, value.high);
    store_be64(bytes + 8, value.low);
}

// gf(2^128) multiplication with the gcm reduction polynomial. Bit loop is slow but tiny
inline U128 ghash_multiply(U128 x, U128 y) noexcept {
    U128 z{0, 0};
    U128 v = y;
    for (unsigned bit = 0; bit < 128; ++bit) {
        const std::uint64_t word = bit < 64 ? x.high : x.low;
        if ((word >> (63 - (bit & 63))) & 1ULL) {
            z.high ^= v.high;
            z.low ^= v.low;
        }
        const std::uint64_t carry = v.low & 1ULL;
        v.low = (v.low >> 1) | (v.high << 63);
        v.high >>= 1;
        if (carry) v.high ^= 0xE100000000000000ULL;
    }
    return z;
}

struct GhashState {
    U128 h;
    U128 y;
};

inline void ghash_block(GhashState& state, const std::uint8_t block[16]) noexcept {
    const U128 x = load_u128(block);
    state.y = ghash_multiply(U128{state.y.high ^ x.high,
                                  state.y.low ^ x.low}, state.h);
}

inline void ghash_bytes(GhashState& state, const std::uint8_t* bytes,
                        std::size_t size) noexcept {
    while (size >= 16) {
        ghash_block(state, bytes);
        bytes += 16;
        size -= 16;
    }
    if (size != 0) {
        std::uint8_t last[16] = {};
        std::memcpy(last, bytes, size);
        ghash_block(state, last);
    }
}

inline void gcm_inc32(std::uint8_t counter[16]) noexcept {
    for (int i = 15; i >= 12; --i) {
        counter[i] = static_cast<std::uint8_t>(counter[i] + 1);
        if (counter[i] != 0) break;
    }
}

inline bool constant_time_equal(const std::uint8_t* a,
                                const std::uint8_t* b,
                                std::size_t size) noexcept {
    std::uint8_t difference = 0;
    for (std::size_t i = 0; i < size; ++i)
        difference = static_cast<std::uint8_t>(difference | (a[i] ^ b[i]));
    return difference == 0;
}

inline bool aes256_gcm_decrypt(const AesGcmDecryptRequest& request) noexcept {
    if (!request.key || !request.nonce || !request.tag || !request.output)
        return false;
    if (request.ciphertext_size != 0 && !request.ciphertext)
        return false;
    if (request.aad_size != 0 && !request.aad)
        return false;

    const auto* key = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.key));
    const auto* nonce = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.nonce));
    const auto* ciphertext = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.ciphertext));
    const auto* aad = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.aad));
    const auto* tag = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.tag));
    auto* output = reinterpret_cast<std::uint8_t*>(
        static_cast<std::uintptr_t>(request.output));

    std::uint8_t round_keys[kAes256RoundKeys];
    aes256_expand_key(key, round_keys);

    std::uint8_t h_block[16] = {};
    aes256_encrypt_block(round_keys, h_block, h_block);

    std::uint8_t j0[16] = {};
    std::memcpy(j0, nonce, kGcmNonceBytes);
    j0[15] = 1;

    GhashState ghash{load_u128(h_block), U128{0, 0}};
    if (request.aad_size != 0)
        ghash_bytes(ghash, aad, request.aad_size);
    if (request.ciphertext_size != 0)
        ghash_bytes(ghash, ciphertext, request.ciphertext_size);

    std::uint8_t lengths[16];
    store_be64(lengths, static_cast<std::uint64_t>(request.aad_size) * 8);
    store_be64(lengths + 8,
               static_cast<std::uint64_t>(request.ciphertext_size) * 8);
    ghash_block(ghash, lengths);

    std::uint8_t masked_j0[16];
    aes256_encrypt_block(round_keys, j0, masked_j0);

    std::uint8_t expected_tag[16];
    std::uint8_t ghash_bytes_out[16];
    store_u128(ghash_bytes_out, ghash.y);
    for (unsigned i = 0; i < 16; ++i)
        expected_tag[i] = static_cast<std::uint8_t>(masked_j0[i] ^ ghash_bytes_out[i]);

    const bool authenticated = constant_time_equal(expected_tag, tag, kGcmTagBytes);
    if (authenticated) {
        std::uint8_t counter[16];
        std::memcpy(counter, j0, 16);
        std::uint8_t keystream[16];
        for (std::size_t offset = 0; offset < request.ciphertext_size;
             offset += 16) {
            gcm_inc32(counter);
            aes256_encrypt_block(round_keys, counter, keystream);
            const std::size_t remaining =
                static_cast<std::size_t>(request.ciphertext_size) - offset;
            const std::size_t block = remaining < 16 ? remaining : 16;
            for (std::size_t i = 0; i < block; ++i)
                output[offset + i] = static_cast<std::uint8_t>(
                    ciphertext[offset + i] ^ keystream[i]);
        }
    }

    secure_wipe(round_keys, sizeof(round_keys));
    secure_wipe(h_block, sizeof(h_block));
    secure_wipe(masked_j0, sizeof(masked_j0));
    secure_wipe(expected_tag, sizeof(expected_tag));
    return authenticated;
}

// SHA-256/HMAC-SHA-256

inline constexpr std::uint32_t kSha256Round[64] = {
    0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u,
    0x923F82A4u, 0xAB1C5ED5u, 0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u,
    0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u, 0xE49B69C1u, 0xEFBE4786u,
    0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
    0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u, 0xC6E00BF3u, 0xD5A79147u,
    0x06CA6351u, 0x14292967u, 0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u,
    0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u, 0xA2BFE8A1u, 0xA81A664Bu,
    0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
    0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au,
    0x5B9CCA4Fu, 0x682E6FF3u, 0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u,
    0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u,
};

inline std::uint32_t rotr32(std::uint32_t value, unsigned amount) noexcept {
    return (value >> amount) | (value << (32 - amount));
}

struct Sha256State {
    std::uint32_t h[8];
    std::uint64_t total;
    std::uint8_t buffer[64];
    std::size_t used;
};

inline void sha256_init(Sha256State& state) noexcept {
    state.h[0] = 0x6A09E667u; state.h[1] = 0xBB67AE85u;
    state.h[2] = 0x3C6EF372u; state.h[3] = 0xA54FF53Au;
    state.h[4] = 0x510E527Fu; state.h[5] = 0x9B05688Cu;
    state.h[6] = 0x1F83D9ABu; state.h[7] = 0x5BE0CD19u;
    state.total = 0;
    state.used = 0;
}

inline void sha256_transform(Sha256State& state,
                             const std::uint8_t block[64]) noexcept {
    std::uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i) {
        w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
               (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<std::uint32_t>(block[i * 4 + 3]);
    }
    for (unsigned i = 16; i < 64; ++i) {
        const std::uint32_t s0 = rotr32(w[i - 15], 7) ^
                                 rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const std::uint32_t s1 = rotr32(w[i - 2], 17) ^
                                 rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    std::uint32_t a = state.h[0], b = state.h[1], c = state.h[2], d = state.h[3];
    std::uint32_t e = state.h[4], f = state.h[5], g = state.h[6], h = state.h[7];
    for (unsigned i = 0; i < 64; ++i) {
        const std::uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const std::uint32_t choice = (e & f) ^ (~e & g);
        const std::uint32_t temp1 = h + s1 + choice + kSha256Round[i] + w[i];
        const std::uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = s0 + majority;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state.h[0] += a; state.h[1] += b; state.h[2] += c; state.h[3] += d;
    state.h[4] += e; state.h[5] += f; state.h[6] += g; state.h[7] += h;
}

inline void sha256_update(Sha256State& state, const void* data,
                          std::size_t size) noexcept {
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    state.total += size;
    while (size != 0) {
        const std::size_t space = 64 - state.used;
        const std::size_t take = size < space ? size : space;
        std::memcpy(state.buffer + state.used, bytes, take);
        state.used += take;
        bytes += take;
        size -= take;
        if (state.used == 64) {
            sha256_transform(state, state.buffer);
            state.used = 0;
        }
    }
}
inline void sha256_final(Sha256State& state,
                         std::uint8_t digest[kSha256Bytes]) noexcept {
    const std::uint64_t bit_length = state.total * 8;
    std::uint8_t padding[72] = {};
    padding[0] = 0x80;
    const std::size_t pad = state.used < 56 ? 56 - state.used
                                            : 120 - state.used;
    sha256_update(state, padding, pad);
    std::uint8_t length_bytes[8];
    store_be64(length_bytes, bit_length);
    sha256_update(state, length_bytes, sizeof(length_bytes));
    for (unsigned i = 0; i < 8; ++i) {
        digest[i * 4] = static_cast<std::uint8_t>(state.h[i] >> 24);
        digest[i * 4 + 1] = static_cast<std::uint8_t>(state.h[i] >> 16);
        digest[i * 4 + 2] = static_cast<std::uint8_t>(state.h[i] >> 8);
        digest[i * 4 + 3] = static_cast<std::uint8_t>(state.h[i]);
    }
    secure_wipe(state.buffer, sizeof(state.buffer));
    state.used = 0;
}

inline bool sha256(const void* data, std::size_t size,
                   std::uint8_t digest[kSha256Bytes]) noexcept {
    if (!data && size != 0) return false;
    Sha256State state;
    sha256_init(state);
    sha256_update(state, data, size);
    sha256_final(state, digest);
    return true;
}

inline bool hmac_sha256(const HmacSha256Request& request) noexcept {
    if (!request.output) return false;
    if (request.key_size != 0 && !request.key) return false;
    if (request.data_size != 0 && !request.data) return false;

    const auto* key = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.key));
    const auto* data = reinterpret_cast<const std::uint8_t*>(
        static_cast<std::uintptr_t>(request.data));
    auto* output = reinterpret_cast<std::uint8_t*>(
        static_cast<std::uintptr_t>(request.output));

    std::uint8_t block_key[kHmacBlockBytes] = {};
    if (request.key_size > kHmacBlockBytes) {
        sha256(key, request.key_size, block_key);
    } else if (request.key_size != 0) {
        std::memcpy(block_key, key, request.key_size);
    }

    std::uint8_t inner_pad[kHmacBlockBytes];
    std::uint8_t outer_pad[kHmacBlockBytes];
    for (std::size_t i = 0; i < kHmacBlockBytes; ++i) {
        inner_pad[i] = static_cast<std::uint8_t>(block_key[i] ^ 0x36u);
        outer_pad[i] = static_cast<std::uint8_t>(block_key[i] ^ 0x5Cu);
    }

    std::uint8_t inner[kSha256Bytes];
    Sha256State state;
    sha256_init(state);
    sha256_update(state, inner_pad, sizeof(inner_pad));
    sha256_update(state, data, request.data_size);
    sha256_final(state, inner);

    sha256_init(state);
    sha256_update(state, outer_pad, sizeof(outer_pad));
    sha256_update(state, inner, sizeof(inner));
    sha256_final(state, output);

    secure_wipe(block_key, sizeof(block_key));
    secure_wipe(inner_pad, sizeof(inner_pad));
    secure_wipe(outer_pad, sizeof(outer_pad));
    secure_wipe(inner, sizeof(inner));
    return true;
}

} // rvm::softcrypto
