// Compiled into aead_runtime_bin.h which is actually used on the packed bin
// no CRT or .rdata
#include "aead.h"

// FNV-1a of the lowercased export name
#define AEGIS_FNV_BASIS 2166136261u
#define AEGIS_FNV_PRIME 16777619u
#define AEGIS_HASH_NT_PROTECT_VIRTUAL_MEMORY 0xC1BE16A6u

static aegis_u16 aegis_rd16(const aegis_u8* p) {
    return (aegis_u16)((aegis_u32)p[0] | ((aegis_u32)p[1] << 8));
}

static aegis_u32 aegis_rd32(const aegis_u8* p) {
    return aead_rd32(p);
}

static aegis_u32 aegis_hash_ascii(const char* s) {
    aegis_u32 h = AEGIS_FNV_BASIS;
    for (;; ++s) {
        char c = *s;
        if (c == 0) break;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        h ^= (aegis_u8)c;
        h *= AEGIS_FNV_PRIME;
    }
    return h;
}

static aegis_u8* aegis_read_peb(void) {
    aegis_u8* p;
    __asm__("movq %%gs:0x60, %0" : "=r"(p));
    return p;
}

static int aegis_is_ntdll(const aegis_u16* buf, aegis_u16 byte_len) {
    if (!buf || byte_len != 18) return 0;
    return ((buf[0] | 0x20) == 'n') && ((buf[1] | 0x20) == 't') &&
           ((buf[2] | 0x20) == 'd') && ((buf[3] | 0x20) == 'l') &&
           ((buf[4] | 0x20) == 'l') && ((buf[5] | 0x20) == '.') &&
           ((buf[6] | 0x20) == 'd') && ((buf[7] | 0x20) == 'l') &&
           ((buf[8] | 0x20) == 'l');
}

// PEB+0x18=PEB_LDR_DATA, +0x28 = InMemoryOrderModuleList head
// LDR_DATA_TABLE_ENTRY: InMemoryOrderLinks+0x10, DllBase+0x30, BaseDllName+0x58
static aegis_u8* aegis_find_ntdll(void) {
    aegis_u8* peb = aegis_read_peb();
    aegis_u8* ldr;
    aegis_u8* head;
    aegis_u8* link;
    int guard;

    if (!peb) return 0;
    ldr = *(aegis_u8**)(peb + 0x18);
    if (!ldr) return 0;
    head = ldr + 0x28;
    link = *(aegis_u8**)head;
    for (guard = 0; link && link != head && guard < 512; ++guard) {
        aegis_u8* entry = link - 0x10;
        aegis_u8* base = *(aegis_u8**)(entry + 0x30);
        aegis_u16 name_len = *(aegis_u16*)(entry + 0x58);
        aegis_u16* name_buf = *(aegis_u16**)(entry + 0x58 + 8);
        if (base && name_buf && aegis_is_ntdll(name_buf, name_len)) return base;
        link = *(aegis_u8**)link;
    }
    return 0;
}

// NT headers: Signature+0x00, NumberOfSections+0x06, SizeOfOptionalHeader+0x14, OptionalHeader+0x18 (Magic+0x00, NumberOfRvaAndSizes+0x6C, DataDirectory+0x70).
// Export directory: NumberOfNames+0x18, AddressOfFunctions+0x1C, AddressOfNames+0x20, AddressOfNameOrdinals+0x24.
static aegis_u8* aegis_find_export(aegis_u8* base, aegis_u32 want_hash) {
    aegis_u8* nt;
    aegis_u8* exp;
    aegis_u32 export_rva;
    aegis_u32 export_size;
    aegis_u32 names;
    aegis_u8* name_table;
    aegis_u8* ordinal_table;
    aegis_u8* function_table;
    aegis_u32 i;

    if (!base) return 0;
    if (aegis_rd16(base) != 0x5A4D) return 0;            // 'MZ'
    nt = base + (aegis_u32)aegis_rd32(base + 0x3C);
    if (aegis_rd32(nt) != 0x00004550u) return 0;         // 'PE\0\0'
    if (aegis_rd16(nt + 0x18) != 0x020B) return 0;       // PE32+
    export_rva = aegis_rd32(nt + 0x18 + 0x70);
    export_size = aegis_rd32(nt + 0x18 + 0x74);
    if (!export_rva || export_size < 40) return 0;

    exp = base + export_rva;
    names = aegis_rd32(exp + 0x18);
    if (names == 0 || names > 8192) return 0;
    name_table = base + aegis_rd32(exp + 0x20);
    ordinal_table = base + aegis_rd32(exp + 0x24);
    function_table = base + aegis_rd32(exp + 0x1C);

    for (i = 0; i < names; ++i) {
        aegis_u32 name_rva = aegis_rd32(name_table + i * 4);
        aegis_u32 function_rva;
        if (aegis_hash_ascii((const char*)(base + name_rva)) != want_hash) continue;
        function_rva = aegis_rd32(function_table + aegis_rd16(ordinal_table + i * 2) * 4);
        if (function_rva >= export_rva && function_rva < export_rva + export_size)
            return 0;
        if (function_rva == 0) return 0;
        return base + function_rva;
    }
    return 0;
}

// Exported entry points

// rcx = ciphertext, rdx = length, r8 = 32-byte key, r9 = 12-byte nonce, [rsp+0x28] = expected 16-byte tag, [rsp+0x30] = 16-byte AAD
// Returns 1 if the tag verifies.
int aegis_aead_verify(const aegis_u8* ct, aegis_u64 len,
                      const aegis_u8* key, const aegis_u8* nonce,
                      const aegis_u8* expected_tag, const aegis_u64* aad) {
    if (!ct || !key || !nonce || !expected_tag || len == 0) return 0;
    return aegis_aead_verify_tag(key, nonce, (const aegis_u8*)aad,
                                 aad ? (aegis_u64)16 : (aegis_u64)0,
                                 ct, len, expected_tag);
}

// rcx = fingerprint, rdx = fp_len, r8 = 32 byte salt, r9 = 48-byte output ([0..32) key, [32..48) nonce).
void aegis_derive_restore_key(const aegis_u8* fp, aegis_u64 fp_len,
                              const aegis_u8* salt, aegis_u8* out) {
    if (!fp || !salt || !out) return;
    aegis_bind_mask(fp, fp_len, salt, out);
}

typedef long (*aegis_nt_protect_fn)(void*, void**, aegis_u64*, aegis_u32, aegis_u32*);

// rcx = base, rdx = size, r8d = new protection, r9 = old-protection out.
// Returns 1 on NT_SUCCESS. Caller restores the previous protection afterwards.
int aegis_protect_region(void* base, aegis_u64 size, aegis_u32 new_protect,
                         aegis_u32* old_protect) {
    aegis_u8* fn_addr;
    aegis_nt_protect_fn fn;
    void* addr;
    aegis_u64 region;
    aegis_u32 old = 0;
    long status;

    if (!base || size == 0) return 0;
    fn_addr = aegis_find_export(aegis_find_ntdll(),
                                AEGIS_HASH_NT_PROTECT_VIRTUAL_MEMORY);
    if (!fn_addr) return 0;
    fn = (aegis_nt_protect_fn)fn_addr;
    addr = base;
    region = size;
    status = fn((void*)(long long)-1, &addr, &region, new_protect, &old);
    if (old_protect) *old_protect = old;
    return status >= 0;
}
