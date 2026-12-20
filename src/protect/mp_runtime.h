#ifndef AEGIS_MP_RUNTIME_H
#define AEGIS_MP_RUNTIME_H

#ifdef __cplusplus
#include <cstdint>
extern "C" {
#else
#include <stdint.h>
#endif

#define MP_STATE_VERSION 9u

#define MP_FLAG_ENABLED 0x1u  // run the verifier at all
#define MP_FLAG_GUARD   0x2u  // protection change guard armed
#define MP_FLAG_CALLER  0x4u
#define MP_FLAG_FILE    0x8u
#define MP_FLAG_DENY_READ 0x10u
#define MP_FLAG_DENY_PROTECT 0x20u
#define MP_FLAG_KNOWN   0x3Fu

#define MP_MAX_PAGES 4096u
#define MP_PAGE_FLAG_RESTORE 0x1u
#define MP_PAGE_FLAG_DENY_READ 0x2u

typedef struct mp_slice {
    uint32_t rva;
    uint32_t size;
    uint32_t flags;
    uint32_t reserved;
    uint64_t digest;
} mp_slice;

typedef struct mp_state {
    uint32_t version;
    uint32_t slice_count;
    uint32_t flags;
    uint32_t cursor;
    uint32_t full_passes;
    uint32_t slices_checked;
    uint32_t mismatch_count;
    uint32_t guard_armed;
    uint32_t guard_hits;
    uint32_t state_rva;
    uint32_t runtime_rva;
    uint32_t response_rva;
    uint32_t guard_rva;
    uint32_t salt_rva;
    uint32_t caller_count;
    uint32_t file_count;
    uint32_t trigger_interval;
    uint64_t seal;
    uint32_t trigger_countdown;
    uint32_t in_verifier;
    uint32_t page_count;
} mp_state;

typedef struct mp_page_entry {
    uint32_t rva;
    uint32_t size;
    uint32_t protection;
    uint32_t flags;
    uint64_t digest;
} mp_page_entry;

typedef struct mp_file_slice {
    uint32_t offset;
    uint32_t size;
    uint64_t digest;
} mp_file_slice;

typedef struct mp_caller_entry {
    uint32_t rva;
    uint32_t gate_id;
    uint32_t target_rva;
    uint32_t verify_site;
} mp_caller_entry;

#define MP_CALLER_ENTRY_BYTES 16u
#define MP_GATE_RESTORE 0xF004u

typedef struct mp_state_runtime {
    uint32_t owner_thread;
    uint32_t reserved;
    uint64_t last_nonce;
} mp_state_runtime;

#define MP_STATE_RUNTIME_BYTES 16u

static uint32_t mp_caller_table_offset(uint32_t slice_count) {
    return (uint32_t)sizeof(mp_state) +
           slice_count * (uint32_t)sizeof(mp_slice);
}

static uint32_t mp_file_table_offset(uint32_t slice_count, uint32_t caller_count) {
    uint32_t offset = mp_caller_table_offset(slice_count) +
                      caller_count * MP_CALLER_ENTRY_BYTES;
    return (offset + 7u) & ~7u;
}

static uint32_t mp_page_table_offset(uint32_t slice_count, uint32_t caller_count,
                                     uint32_t file_count) {
    uint32_t offset = mp_file_table_offset(slice_count, caller_count) +
                      file_count * (uint32_t)sizeof(mp_file_slice);
    return (offset + 7u) & ~7u;
}

static uint64_t mp_state_block_size(uint32_t slice_count, uint32_t caller_count, uint32_t file_count, uint32_t page_count) {
    return (uint64_t)mp_page_table_offset(slice_count, caller_count, file_count) + (uint64_t)page_count * (uint64_t)sizeof(mp_page_entry);
}

#ifdef __cplusplus
}
#endif

#endif
