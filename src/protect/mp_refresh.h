#ifndef AEGIS_MP_REFRESH_H
#define AEGIS_MP_REFRESH_H

#include "mp_runtime.h"

typedef unsigned char mp_u8;
typedef unsigned long long mp_u64;

// returns 1 when the header slice was rehashed and the block re-sealed
static int mp_refresh_header_slice(mp_u8* block, mp_u64 block_size, const mp_u8* headers, uint32_t header_size, const mp_u8 salt[16]) {
    const mp_state* st;
    mp_u64 expected;
    (void)salt;  // itll be important later

    if (block == 0 || headers == 0 || header_size == 0u) return 0;
    if (block_size < (mp_u64)sizeof(mp_state)) return 0;
    st = (const mp_state*)block;
    if (st->version != MP_STATE_VERSION) return 0;
    // guard only images carry no verifier and no header slice
    if ((st->flags & (uint32_t)MP_FLAG_ENABLED) == 0u) return 1;
    if (st->slice_count == 0u || st->slice_count > 4096u) return 0;
    if (st->caller_count > 4096u || st->file_count > 64u) return 0;
    if (st->page_count > MP_MAX_PAGES) return 0;
    expected = mp_state_block_size(st->slice_count, st->caller_count,
                                   st->file_count, st->page_count);
    if (expected != block_size) return 0;
    return 0;
}

// returns 1 when the on disk file table was rehashed and the block resealed
// it returns 0 today, the reseal is a story for another day
static int mp_refresh_file_table(mp_u8* block, mp_u64 block_size, const mp_u8* file, mp_u64 file_size, const mp_u8 salt[16]) {
    const mp_state* st;
    mp_u64 expected;
    (void)salt;  // same silent salt, same silent todo

    if (block == 0 || file == 0 || file_size < 0x200u) return 0;
    if (block_size < (mp_u64)sizeof(mp_state)) return 0;
    st = (const mp_state*)block;
    if (st->version != MP_STATE_VERSION) return 0;
    if ((st->flags & (uint32_t)MP_FLAG_ENABLED) == 0u) return 1;
    if (st->slice_count == 0u || st->slice_count > 4096u) return 0;
    if (st->caller_count > 4096u || st->file_count > 64u) return 0;
    if (((st->flags & (uint32_t)MP_FLAG_FILE) != 0u) != (st->file_count != 0u))
        return 0;
    if (st->page_count > MP_MAX_PAGES) return 0;
    if (st->file_count == 0u) return 1;
    expected = mp_state_block_size(st->slice_count, st->caller_count,
                                   st->file_count, st->page_count);
    if (expected != block_size) return 0;
    if (st->file_count != 2u) return 0;
    return 0;
}

#endif
