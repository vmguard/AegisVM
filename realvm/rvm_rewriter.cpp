#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "rvm_crypto.hpp"

namespace {

// no windows.h :(
struct PeDosHeader {
    std::uint16_t e_magic;
    std::uint16_t e_cblp;
    std::uint16_t e_cp;
    std::uint16_t e_crlc;
    std::uint16_t e_cparhdr;
    std::uint16_t e_minalloc;
    std::uint16_t e_maxalloc;
    std::uint16_t e_ss;
    std::uint16_t e_sp;
    std::uint16_t e_csum;
    std::uint16_t e_ip;
    std::uint16_t e_cs;
    std::uint16_t e_lfarlc;
    std::uint16_t e_ovno;
    std::uint16_t e_res[4];
    std::uint16_t e_oemid;
    std::uint16_t e_oeminfo;
    std::uint16_t e_res2[10];
    std::int32_t e_lfanew;
};
static_assert(sizeof(PeDosHeader) == 64, "dos header must be 64 bytes");

struct PeFileHeader {
    std::uint16_t Machine;
    std::uint16_t NumberOfSections;
    std::uint32_t TimeDateStamp;
    std::uint32_t PointerToSymbolTable;
    std::uint32_t NumberOfSymbols;
    std::uint16_t SizeOfOptionalHeader;
    std::uint16_t Characteristics;
};
static_assert(sizeof(PeFileHeader) == 20, "file header must be 20 bytes");

struct PeDataDirectory {
    std::uint32_t VirtualAddress;
    std::uint32_t Size;
};
static_assert(sizeof(PeDataDirectory) == 8, "data directory entry must be 8 bytes");

struct PeOptionalHeader64 {
    std::uint16_t Magic;
    std::uint8_t MajorLinkerVersion;
    std::uint8_t MinorLinkerVersion;
    std::uint32_t SizeOfCode;
    std::uint32_t SizeOfInitializedData;
    std::uint32_t SizeOfUninitializedData;
    std::uint32_t AddressOfEntryPoint;
    std::uint32_t BaseOfCode;
    std::uint64_t ImageBase;
    std::uint32_t SectionAlignment;
    std::uint32_t FileAlignment;
    std::uint16_t MajorOperatingSystemVersion;
    std::uint16_t MinorOperatingSystemVersion;
    std::uint16_t MajorImageVersion;
    std::uint16_t MinorImageVersion;
    std::uint16_t MajorSubsystemVersion;
    std::uint16_t MinorSubsystemVersion;
    std::uint32_t Win32VersionValue;
    std::uint32_t SizeOfImage;
    std::uint32_t SizeOfHeaders;
    std::uint32_t CheckSum;
    std::uint16_t Subsystem;
    std::uint16_t DllCharacteristics;
    std::uint64_t SizeOfStackReserve;
    std::uint64_t SizeOfStackCommit;
    std::uint64_t SizeOfHeapReserve;
    std::uint64_t SizeOfHeapCommit;
    std::uint32_t LoaderFlags;
    std::uint32_t NumberOfRvaAndSizes;
    PeDataDirectory DataDirectory[16];
};
static_assert(sizeof(PeOptionalHeader64) == 240, "pe32+ optional header must be 240 bytes");

struct PeNtHeaders64 {
    std::uint32_t Signature;
    PeFileHeader FileHeader;
    PeOptionalHeader64 OptionalHeader;
};
static_assert(sizeof(PeNtHeaders64) == 264, "nt headers must be 264 bytes");

struct PeSectionHeader {
    char Name[8];
    std::uint32_t VirtualSize;
    std::uint32_t VirtualAddress;
    std::uint32_t SizeOfRawData;
    std::uint32_t PointerToRawData;
    std::uint32_t PointerToRelocations;
    std::uint32_t PointerToLinenumbers;
    std::uint16_t NumberOfRelocations;
    std::uint16_t NumberOfLinenumbers;
    std::uint32_t Characteristics;
};
static_assert(sizeof(PeSectionHeader) == 40, "section header must be 40 bytes");

struct PeView {
    PeNtHeaders64 nt{};
    std::size_t nt_offset = 0;
};

// Region markers
struct RvmMarker {
    std::size_t offset = 0;  // file offset
    bool begin = true;
};

struct RvmRegion {
    std::size_t begin = 0;  // file offset of RvmBegin
    std::size_t end = 0;  // file offset of RvmEnd
};

static constexpr char kMarkerBegin[] = "RvmBegin";
static constexpr char kMarkerEnd[] = "RvmEnd";

static constexpr std::uint32_t kPeMagicMz = 0x5A4D;
static constexpr std::uint32_t kPeMagicNt = 0x00004550;
static constexpr std::uint16_t kPeMagic64 = 0x20B;
static constexpr std::uint16_t kPeMachineAmd64 = 0x8664;
static constexpr std::uint32_t kScnCntCode = 0x00000020;
static constexpr std::uint32_t kScnMemExecute = 0x20000000;
static constexpr std::uint32_t kScnMemRead = 0x40000000;

static std::uint32_t align_u32(std::uint32_t value, std::uint32_t alignment) {
    if (alignment == 0) return value;
    return (value + alignment - 1) & ~(alignment - 1);
}

static bool fits_rel32(std::int64_t displacement) {
    return displacement >= INT32_MIN && displacement <= INT32_MAX;
}

// File I/O
static bool read_file(const char* path, std::vector<std::uint8_t>& out) {
    if (path == nullptr) return false;
    std::FILE* file = std::fopen(path, "rb");
    if (file == nullptr) return false;
    bool ok = true;
    if (std::fseek(file, 0, SEEK_END) != 0) {
        ok = false;
    }
    const long size = ok ? std::ftell(file) : -1;
    if (size <= 0) ok = false;
    if (ok && std::fseek(file, 0, SEEK_SET) != 0) ok = false;
    if (ok) {
        try {
            out.resize(static_cast<std::size_t>(size));
        } catch (...) {
            ok = false;
        }
        if (ok) {
            const std::size_t actual = std::fread(out.data(), 1, out.size(), file);
            ok = actual == out.size() && std::ferror(file) == 0;
        }
    }
    if (std::fclose(file) != 0) ok = false;
    if (!ok) out.clear();
    return ok;
}

static bool write_file(const char* path, const std::vector<std::uint8_t>& buf) {
    if (path == nullptr) return false;
    std::FILE* file = std::fopen(path, "wb");
    if (file == nullptr) return false;
    const std::size_t written = std::fwrite(buf.data(), 1, buf.size(), file);
    const bool closed = std::fclose(file) == 0;
    return written == buf.size() && closed;
}

// Bytecode encryption and integrity helpers
static std::uint32_t fnv1a_32(const std::uint8_t* data, std::size_t size) {
    std::uint32_t hash = 0x811C9DC5u;
    for (std::size_t i = 0; i < size; ++i) {
        hash ^= data[i];
        hash *= 0x01000193u;
    }
    return hash;
}

static std::uint32_t derive_region_key(std::uint32_t base_hash, std::uint32_t region_index) {
    std::uint32_t key = base_hash ^ (0x9E3779B9u * region_index) ^ 0xABCD1234u;
    if (key == 0) key = 0xDEADBEEFu;
    return key;
}

// Same stream the runtime reverses before it reads a record
static void rvm_xor_crypt(std::uint8_t* data, std::size_t size, std::uint32_t key) {
    if (data == nullptr || key == 0) return;
    for (std::size_t i = 0; i < size; ++i) {
        key = key * 1664525u + 1013904223u;
        data[i] ^= static_cast<std::uint8_t>(key >> 24);
    }
}

struct StubReferenceLayout {
    std::uint32_t magic;  // kStubReferenceMagic
    std::uint32_t execute_lea_off;  // 4C 8D 1D, lea r11 = runtime entry
    std::uint32_t bytecode_lea_off;  // 48 8D 05, lea rax = bytecode
    std::uint32_t coverage_lea_off;  // 48 8D 05, 0 when the body is not covered
    std::uint32_t allowlist_lea_off;  // 48 8D 05, 0 when there are no descriptors
    std::uint32_t shadow_lea_off;  // 48 8D 05, 0 when no shadow table is published
    std::uint32_t resume_lea_off;  // 48 8D 05, 0 when no resume map is published
    std::uint32_t escape_lea_off;  // 48 8D 05, 0 when no escape table is published
    std::uint32_t handler_lea_off;  // 48 8D 05, per-region handler descriptor table
};
static_assert(sizeof(StubReferenceLayout) == 36, "the stub reference record is a fixed-size plaintext blob");
static constexpr std::uint32_t kStubReferenceMagic = 0x354C5253u;  // SRL5
static constexpr std::size_t kStubReferenceRecordOffset = 9;
static constexpr std::uint8_t kStubReferenceSkipBytes = static_cast<std::uint8_t>(sizeof(StubReferenceLayout));

enum class RuntimeMode { Standard, Hardened };

static constexpr std::uint32_t kRuntimeModeMarkerStandard = 0x524D5354u;  // RMST
static constexpr std::uint32_t kRuntimeModeMarkerHardened = 0x524D4844u;  // RMHD

static std::uint32_t runtime_mode_marker(RuntimeMode mode) noexcept {
    return mode == RuntimeMode::Hardened ? kRuntimeModeMarkerHardened : kRuntimeModeMarkerStandard;
}

static const char* runtime_mode_name(RuntimeMode mode) noexcept {
    return mode == RuntimeMode::Hardened ? "hardened" : "standard";
}

static bool parse_runtime_option(const char* arg, RuntimeMode& mode) {
    if (arg == nullptr) return false;
    if (std::strcmp(arg, "--runtime=standard") == 0) {
        mode = RuntimeMode::Standard;
        return true;
    }
    if (std::strcmp(arg, "--runtime=hardened") == 0) {
        mode = RuntimeMode::Hardened;
        return true;
    }
    return false;
}

enum class EntryProfile : std::uint32_t {
    Off = 0,  // skip the probe entirely
    Report = 1,  // run it, never refuse
    Refuse = 2,  // fail closed on strong VM evidence or an integrity read
};

static bool parse_entry_profile_option(const char* arg, EntryProfile& profile) {
    if (!arg) return false;
    if (std::strcmp(arg, "--entry-profile=off") == 0) {
        profile = EntryProfile::Off;
        return true;
    }
    if (std::strcmp(arg, "--entry-profile=report") == 0) {
        profile = EntryProfile::Report;
        return true;
    }
    if (std::strcmp(arg, "--entry-profile=refuse") == 0) {
        profile = EntryProfile::Refuse;
        return true;
    }
    return false;
}

static const char* entry_profile_name(EntryProfile profile) noexcept {
    switch (profile) {
    case EntryProfile::Off: return "off";
    case EntryProfile::Report: return "report";
    case EntryProfile::Refuse: return "refuse";
    }
    return "refuse";
}

static bool validate_aslr_support(const PeNtHeaders64* nt) {
    constexpr std::uint16_t kDynamicBase = 0x0040;
    const auto& reloc = nt->OptionalHeader.DataDirectory[5];
    if ((nt->OptionalHeader.DllCharacteristics & kDynamicBase) != 0 && (reloc.VirtualAddress == 0 || reloc.Size == 0)) {
        std::fprintf(stderr,
                     "FATAL: input enables ASLR but has no relocation directory; "
                     "rewritten image cannot be validated for rebasing.\n");
        return false;
    }
    return true;
}

// NOP fill for a body the rewriter takes over, patterned so a second run can spot it
static constexpr std::uint8_t kVirtualizedNoopPattern[] = {
    0x90,  // nop
    0x66, 0x90,  // xchg ax, ax
    0x0F, 0x1F, 0x00  // nop dword ptr [rax]
};

static void fill_virtualized_body(std::uint8_t* dst, std::size_t size) {
    constexpr std::size_t pattern_size = sizeof(kVirtualizedNoopPattern);
    std::size_t offset = 0;
    for (; offset + pattern_size <= size; offset += pattern_size)
        std::memcpy(dst + offset, kVirtualizedNoopPattern, pattern_size);
    for (; offset < size; ++offset)
        dst[offset] = 0x90;
}

static bool is_virtualized_body(const std::uint8_t* src, std::size_t size) {
    constexpr std::size_t pattern_size = sizeof(kVirtualizedNoopPattern);
    std::size_t offset = 0;
    for (; offset + pattern_size <= size; offset += pattern_size) {
        if (std::memcmp(src + offset, kVirtualizedNoopPattern, pattern_size) != 0) return false;
    }
    for (; offset < size; ++offset)
        if (src[offset] != 0x90) return false;
    return true;
}

// seeded rewrite stream, same seed gives the same mutations
namespace {
struct RewriteSeedStream {
    bool active = false;
    std::array<std::uint8_t, 16> master{};
    std::uint64_t block_index = 0;
    std::array<std::uint8_t, 32> block{};
    std::size_t block_offset = sizeof(block);
};
RewriteSeedStream g_rewrite_seed;
constexpr std::uint8_t kRewriteSeedDomain[16] = {'A', 'e', 'g', 'i', 's', 'V', 'M', '.', '3', '2', '.', '1', '1', 'D', 'R', 'B'};

bool refill_rewrite_seed_block() {
    std::array<std::uint8_t, 16 + sizeof(kRewriteSeedDomain) + 8> material{};
    std::memcpy(material.data(), g_rewrite_seed.master.data(), 16);
    std::memcpy(material.data() + 16, kRewriteSeedDomain, sizeof(kRewriteSeedDomain));
    const std::uint64_t index = g_rewrite_seed.block_index++;
    std::memcpy(material.data() + 16 + sizeof(kRewriteSeedDomain), &index, sizeof(index));
    const bool ok = rvm::crypto::sha256(material.data(), material.size(), g_rewrite_seed.block);
    rvm::crypto::secure_wipe(material);
    g_rewrite_seed.block_offset = ok ? 0 : g_rewrite_seed.block.size();
    return ok;
}

bool rewrite_random(std::uint8_t* output, std::size_t size) {
    if (!g_rewrite_seed.active) return rvm::crypto::random_bytes(output, size);
    while (size != 0) {
        const std::size_t room = g_rewrite_seed.block.size() - g_rewrite_seed.block_offset;
        if (room == 0 && !refill_rewrite_seed_block()) return false;
        const std::size_t avail = g_rewrite_seed.block.size() - g_rewrite_seed.block_offset;
        const std::size_t take = size < avail ? size : avail;
        std::memcpy(output, g_rewrite_seed.block.data() + g_rewrite_seed.block_offset, take);
        g_rewrite_seed.block_offset += take;
        output += take;
        size -= take;
    }
    return true;
}

template <std::size_t N>
bool rewrite_random(std::array<std::uint8_t, N>& output) {
    return rewrite_random(output.data(), output.size());
}
}  // namespace

static double percent_of(std::size_t part, std::size_t whole) {
    return whole == 0 ? 0.0 : 100.0 * static_cast<double>(part) / static_cast<double>(whole);
}

static std::string manifest_escape(const char* text) {
    std::string out;
    if (!text) return out;
    for (const char* p = text; *p; ++p) {
        const unsigned char c = static_cast<unsigned char>(*p);
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                char buffer[8];
                std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                out += buffer;
            } else {
                out += static_cast<char>(c);
            }
            break;
        }
    }
    return out;
}

// pe helpers
static bool read_pe_view(const std::vector<std::uint8_t>& img, PeView& view) {
    if (img.size() < sizeof(PeDosHeader)) return false;
    PeDosHeader dos{};
    std::memcpy(&dos, img.data(), sizeof(dos));
    if (dos.e_magic != kPeMagicMz) return false;
    if (dos.e_lfanew < 0) return false;
    const std::size_t nt_offset = static_cast<std::size_t>(dos.e_lfanew);
    if (nt_offset + sizeof(PeNtHeaders64) > img.size()) return false;
    std::memcpy(&view.nt, img.data() + nt_offset, sizeof(view.nt));
    view.nt_offset = nt_offset;
    if (view.nt.Signature != kPeMagicNt) return false;
    if (view.nt.OptionalHeader.Magic != kPeMagic64) return false;
    if (view.nt.FileHeader.Machine != kPeMachineAmd64) return false;
    return true;
}

static bool read_section(const std::vector<std::uint8_t>& img, const PeView& view, unsigned index, PeSectionHeader& out) {
    if (index >= view.nt.FileHeader.NumberOfSections) return false;
    const std::size_t offset = view.nt_offset + sizeof(PeNtHeaders64) + static_cast<std::size_t>(index) * sizeof(PeSectionHeader);
    if (offset + sizeof(PeSectionHeader) > img.size()) return false;
    std::memcpy(&out, img.data() + offset, sizeof(out));
    return true;
}

static bool read_sections(const std::vector<std::uint8_t>& img, const PeView& view, std::vector<PeSectionHeader>& sections) {
    sections.clear();
    for (unsigned i = 0; i < view.nt.FileHeader.NumberOfSections; ++i) {
        PeSectionHeader section{};
        if (!read_section(img, view, i, section)) return false;
        sections.push_back(section);
    }
    return true;
}

static std::string section_name(const PeSectionHeader& section) {
    char name[9] = {};
    std::memcpy(name, section.Name, 8);
    return std::string(name);
}

static bool rva_to_file(const std::vector<std::uint8_t>& img, const PeView& view, std::uint32_t rva, std::size_t& offset) {
    for (unsigned i = 0; i < view.nt.FileHeader.NumberOfSections; ++i) {
        PeSectionHeader section{};
        if (!read_section(img, view, i, section)) return false;
        const std::uint32_t span = section.VirtualSize != 0 ? section.VirtualSize : section.SizeOfRawData;
        if (rva < section.VirtualAddress) continue;
        const std::uint32_t delta = rva - section.VirtualAddress;
        if (delta >= span) continue;
        if (delta >= section.SizeOfRawData) return false;  // zero-filled tail
        offset = static_cast<std::size_t>(section.PointerToRawData) + delta;
        return offset < img.size();
    }
    return false;
}

static bool file_to_rva(const std::vector<std::uint8_t>& img, const PeView& view, std::size_t offset, std::uint32_t& rva) {
    for (unsigned i = 0; i < view.nt.FileHeader.NumberOfSections; ++i) {
        PeSectionHeader section{};
        if (!read_section(img, view, i, section)) return false;
        if (offset < section.PointerToRawData) continue;
        const std::size_t delta = offset - section.PointerToRawData;
        if (delta >= section.SizeOfRawData) continue;
        rva = section.VirtualAddress + static_cast<std::uint32_t>(delta);
        return true;
    }
    return false;
}

static std::uint32_t next_section_rva(const PeNtHeaders64& nt, const std::vector<PeSectionHeader>& sections) {
    const std::uint32_t alignment = nt.OptionalHeader.SectionAlignment != 0 ? nt.OptionalHeader.SectionAlignment : 0x1000;
    std::uint32_t end = align_u32(nt.OptionalHeader.SizeOfHeaders, alignment);
    for (const PeSectionHeader& section : sections) {
        const std::uint32_t size = section.VirtualSize > section.SizeOfRawData ? section.VirtualSize : section.SizeOfRawData;
        const std::uint32_t section_end = align_u32(section.VirtualAddress + size, alignment);
        if (section_end > end) end = section_end;
    }
    return end;
}

// TODO: extend the section table, align the payload, patch SizeOfImage and Checksum
static bool append_pe_section(std::vector<std::uint8_t>& img, const std::string& name, const std::vector<std::uint8_t>& payload, std::uint32_t characteristics) {
    (void)img;
    (void)name;
    (void)payload;
    (void)characteristics;
    return false;
}

static bool validate_layout(const std::vector<std::uint8_t>& img, const PeView& view) {
    const PeNtHeaders64& nt = view.nt;
    if (nt.OptionalHeader.SectionAlignment == 0 || nt.OptionalHeader.FileAlignment == 0) {
        std::fprintf(stderr, "validate: zero section or file alignment\n");
        return false;
    }
    const std::size_t table_end = view.nt_offset + sizeof(PeNtHeaders64) + static_cast<std::size_t>(nt.FileHeader.NumberOfSections) * sizeof(PeSectionHeader);
    if (table_end > img.size()) {
        std::fprintf(stderr, "validate: section table runs past the file\n");
        return false;
    }
    if (nt.OptionalHeader.SizeOfImage == 0) {
        std::fprintf(stderr, "validate: empty image size\n");
        return false;
    }
    for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        PeSectionHeader section{};
        if (!read_section(img, view, i, section)) {
            std::fprintf(stderr, "validate: section %u is unreadable\n", i);
            return false;
        }
        if (section.SizeOfRawData == 0) continue;
        const std::uint64_t end = static_cast<std::uint64_t>(section.PointerToRawData) + section.SizeOfRawData;
        if (end > img.size()) {
            std::fprintf(stderr, "validate: section %u data runs past the file\n", i);
            return false;
        }
    }
    return true;
}

// One record per handler-bearing frame the region can fault in, so the runtime and the validator find the guest handler without walking .pdata
struct RegionShadowTable {
    std::vector<std::uint8_t> records;
    std::uint32_t handler_frames = 0;
};

static bool build_region_shadow_table(const std::vector<std::uint8_t>& img, const PeView& view, const RvmRegion& region, RegionShadowTable& table, const char** why) {
    (void)img;
    (void)view;
    (void)region;
    table = RegionShadowTable{};
    if (why) *why = "shadow table decoding is not implemented yet";
    return false;
}

// one entry per emitted record, so a handler that names an address inside the region has a record to continue at
struct RvmResumeEntry {
    std::uint32_t guest_rva = 0;
    std::uint32_t record = 0;
};

static constexpr std::uint32_t kResumeMapMagic = 0x4D525357u;  // RWSM
static constexpr std::uint32_t kResumeMapVersion = 1;
static constexpr std::uint32_t kResumeMapMax = 4096;
static constexpr std::size_t kResumeMapHeader = 16;
static constexpr std::size_t kResumeMapEntry = 8;

struct RegionResumeMap {
    std::vector<RvmResumeEntry> entries;
    std::uint32_t instructions = 0;
};

static void put_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i)
        out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

static std::uint32_t get_u32_le(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) | (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

static std::size_t resume_map_bytes(std::uint32_t entries) {
    return kResumeMapHeader + static_cast<std::size_t>(entries) * kResumeMapEntry;
}

// TODO: record the guest rva of every emitted record in the translator, then fill this map from that list
static bool build_region_resume_map(const std::vector<std::uint8_t>& img, const RvmRegion& region, const std::vector<std::uint8_t>& bytecode, RegionResumeMap& map, const char** why) {
    (void)img;
    (void)region;
    (void)bytecode;
    map = RegionResumeMap{};
    if (why) *why = "record rvas are not recorded yet";
    return false;
}

// the blob the runtime reads: header, then ascending guest rva and record pairs
static bool serialize_region_resume_map(const RegionResumeMap& map, std::vector<std::uint8_t>& out, const char** why) {
    out.clear();
    if (map.entries.empty()) {
        if (why) *why = "the resume map holds no entry";
        return false;
    }
    if (map.entries.size() > kResumeMapMax) {
        if (why) *why = "the resume map holds too many entries";
        return false;
    }
    if (map.instructions == 0) {
        if (why) *why = "the resume map names no instruction";
        return false;
    }
    std::uint32_t previous = 0;
    for (std::size_t i = 0; i < map.entries.size(); ++i) {
        const RvmResumeEntry& entry = map.entries[i];
        if (i != 0 && entry.guest_rva <= previous) {
            if (why) *why = "the resume entries are not sorted";
            return false;
        }
        if (entry.record >= map.instructions) {
            if (why) *why = "a resume entry leaves the bytecode stream";
            return false;
        }
        previous = entry.guest_rva;
    }
    out.reserve(resume_map_bytes(static_cast<std::uint32_t>(map.entries.size())));
    put_u32_le(out, kResumeMapMagic);
    put_u32_le(out, kResumeMapVersion);
    put_u32_le(out, static_cast<std::uint32_t>(map.entries.size()));
    put_u32_le(out, map.instructions);
    for (const RvmResumeEntry& entry : map.entries) {
        put_u32_le(out, entry.guest_rva);
        put_u32_le(out, entry.record);
    }
    if (why) *why = nullptr;
    return true;
}

// --validate check: an entry outside the stream or out of order would make the exact
// lookup answer for an address the rewriter never emitted
static bool validate_region_resume_map(const std::uint8_t* map, std::size_t size, std::uint32_t image_size, const char** why) {
    if (map == nullptr || size < kResumeMapHeader) {
        if (why) *why = "resume map header is missing";
        return false;
    }
    if (get_u32_le(map) != kResumeMapMagic) {
        if (why) *why = "resume map magic mismatch";
        return false;
    }
    if (get_u32_le(map + 4) != kResumeMapVersion) {
        if (why) *why = "resume map version mismatch";
        return false;
    }
    const std::uint32_t count = get_u32_le(map + 8);
    const std::uint32_t instructions = get_u32_le(map + 12);
    if (count == 0 || instructions == 0) {
        if (why) *why = "resume map is empty";
        return false;
    }
    if (count > kResumeMapMax || size != resume_map_bytes(count)) {
        if (why) *why = "resume map size does not match its count";
        return false;
    }
    std::uint32_t previous = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uint8_t* entry = map + kResumeMapHeader + i * kResumeMapEntry;
        const std::uint32_t guest_rva = get_u32_le(entry);
        const std::uint32_t record = get_u32_le(entry + 4);
        if (guest_rva >= image_size) {
            if (why) *why = "a resume entry leaves the published image";
            return false;
        }
        if (i != 0 && guest_rva <= previous) {
            if (why) *why = "resume entries are unsorted";
            return false;
        }
        if (record >= instructions) {
            if (why) *why = "a resume entry leaves the bytecode stream";
            return false;
        }
        previous = guest_rva;
    }
    if (why) *why = nullptr;
    return true;
}

// --seed: material for the seeded rewrite stream
static bool seed_rewrite_stream(const std::array<std::uint8_t, 16>& master) {
    g_rewrite_seed = RewriteSeedStream{};
    g_rewrite_seed.master = master;
    g_rewrite_seed.active = true;
    return refill_rewrite_seed_block();
}

// the two halves of the key, they never meet in public
struct RegionCrypto {
    // plaintext fragments kept only during rewriting and validation
    std::uint64_t key_part = 0;
    std::uint64_t checksum_part = 0;
    std::uint64_t stored_key_part = 0;
    std::uint64_t stored_checksum_part = 0;
    std::uint64_t key_mask = 0;
    std::uint64_t checksum_mask = 0;
};

// drakes latest album on the bytecode
static bool apply_random_bytecode_obfuscation(std::vector<std::uint8_t>& bytecode, bool checks_declared, bool coverage_declared, unsigned clone_count, std::uint32_t base_seed, std::uint32_t* out_seed = nullptr) {
    if (bytecode.size() < sizeof(rvm::RvmBytecodeHeader)) return false;
    auto* header = reinterpret_cast<rvm::RvmBytecodeHeader*>(bytecode.data());
    if (header->magic != rvm::RVM_BC_MAGIC || header->version != rvm::RVM_BC_VERSION || header->num_insns == 0 || bytecode.size() != sizeof(rvm::RvmBytecodeHeader) + static_cast<std::size_t>(header->num_insns) * sizeof(rvm::RvmInstruction)) return false;

    std::uint32_t seed = base_seed;
    if (seed == 0) {
        std::array<std::uint8_t, sizeof(std::uint32_t)> random_seed{};
        if (!rewrite_random(random_seed)) return false;
        std::memcpy(&seed, random_seed.data(), sizeof(seed));
    }
    seed &= rvm::RVM_BC_OPCODE_SEED_MASK;
    if (seed == 0) seed = 0x13579BDFu;
    seed = rvm::rvm_region_clone_seed(seed, clone_count);
    seed = coverage_declared ? (seed | rvm::RVM_BC_IN_STREAM_COVERAGE) : (seed & ~rvm::RVM_BC_IN_STREAM_COVERAGE);
    if (out_seed) *out_seed = seed;
    for (std::uint32_t i = 0; i < header->num_insns; ++i) {
        auto* insn = reinterpret_cast<rvm::RvmInstruction*>(bytecode.data() + sizeof(rvm::RvmBytecodeHeader) + static_cast<std::size_t>(i) * sizeof(rvm::RvmInstruction));
        const std::uint8_t logical = rvm::rvm_decode_opcode(insn->opcode);
        if (logical >= rvm::RVM_MAX) return false;
        if (rvm::superop::is_fused_kind(rvm::superop::kind_from_opcode(logical))) {
            const rvm::superop::Kind kind = rvm::superop::kind_from_opcode(logical);
            unsigned ordinal = 0;
            if (logical == rvm::RVM_SUPER_MOV_RI_ALU && (static_cast<std::uint32_t>(insn->_pad) & (1u << 21)) != 0) ordinal = 1;
            const std::uint8_t id = rvm::superop::encode_id(seed, kind, ordinal);
            if (id == 0xFF) return false;
            insn->_pad = static_cast<std::int32_t>((static_cast<std::uint32_t>(insn->_pad) & ~0xFFu) | id);
        }
        insn->opcode = rvm::rvm_encode_opcode_seed(logical, seed, static_cast<std::size_t>(i));
        rvm::rvm_encode_instruction_storage(*insn, seed, static_cast<std::size_t>(i));
    }
    header->data_size = rvm::RVM_BC_OPCODE_SEED_FLAG | seed | (checks_declared ? rvm::RVM_BC_IN_STREAM_CHECKS : 0u);
    return true;
}

struct RegionPlan {
    std::uint32_t seed = 0;
    std::size_t native_bytes = 0;
    std::size_t record_budget = 0;
    std::vector<std::string> escapes;  // instructions that cannot be translated yet, but maybe soon
};

static RegionPlan plan_region(const std::vector<std::uint8_t>& img, const RvmRegion& region, unsigned index) {
    RegionPlan plan;
    plan.native_bytes = region.end - region.begin;
    plan.seed = derive_region_key(fnv1a_32(img.data() + region.begin, plan.native_bytes), static_cast<std::uint32_t>(index + 1));
    // 16 byte records with room to grow past the native length
    plan.record_budget = plan.native_bytes / 16 * 3 + 256;
    return plan;
}

// marker scan
static void find_markers(const std::vector<std::uint8_t>& img, std::vector<RvmMarker>& markers) {
    const auto scan = [&img, &markers](const char* needle, bool begin) {
        const std::size_t length = std::strlen(needle);
        if (length > img.size()) return;
        for (std::size_t i = 0; i + length <= img.size(); ++i) {
            if (std::memcmp(img.data() + i, needle, length) == 0) markers.push_back(RvmMarker{i, begin});
        }
    };
    scan(kMarkerBegin, true);
    scan(kMarkerEnd, false);
    std::stable_sort(markers.begin(), markers.end(), [](const RvmMarker& a, const RvmMarker& b) {
        return a.offset < b.offset;
    });
}

static std::vector<RvmRegion> pair_regions(const std::vector<RvmMarker>& markers, unsigned& unpaired) {
    std::vector<RvmRegion> regions;
    std::vector<std::size_t> open;
    unpaired = 0;
    for (const RvmMarker& marker : markers) {
        if (marker.begin) {
            open.push_back(marker.offset);
            continue;
        }
        if (open.empty()) {
            ++unpaired;  // end without a begin
            continue;
        }
        const std::size_t begin = open.back();
        open.pop_back();
        if (marker.offset <= begin) {
            ++unpaired;
            continue;
        }
        regions.push_back(RvmRegion{begin, marker.offset});
    }
    unpaired += static_cast<unsigned>(open.size());
    return regions;
}

static void print_usage(const char* program) {
    std::fprintf(stderr,
                 "Usage: %s [--runtime=standard|hardened] <input.exe> [output.exe]\n"
                 "       %s --validate <image.exe>\n",
                 program, program);
}

static void print_sections(const std::vector<PeSectionHeader>& sections) {
    for (const PeSectionHeader& section : sections) {
        std::printf("  %-8s rva=0x%08x vsize=%u raw=0x%08x size=%u flags=0x%08x\n", section_name(section).c_str(), section.VirtualAddress, section.VirtualSize, section.PointerToRawData, section.SizeOfRawData, section.Characteristics);
    }
}

static void print_regions(const std::vector<RvmRegion>& regions) {
    for (std::size_t i = 0; i < regions.size(); ++i) {
        const RvmRegion& region = regions[i];
        std::printf("  region %zu 0x%zx..0x%zx (%zu bytes)\n", i, region.begin, region.end, region.end - region.begin);
    }
}

}  // namespace

int main(int argc, char** argv) {
    RuntimeMode runtime = RuntimeMode::Standard;
    bool validate_only = false;
    const char* input = nullptr;
    const char* output = nullptr;

    for (int argi = 1; argi < argc; ++argi) {
        const char* arg = argv[argi];
        if (arg == nullptr) continue;
        if (std::strcmp(arg, "--validate") == 0) {
            validate_only = true;
            continue;
        }
        if (parse_runtime_option(arg, runtime)) continue;
        if (arg[0] == '-' && arg[1] != '\0') {
            std::fprintf(stderr, "rvm_rewriter: unknown option %s\n", arg);
            print_usage(argv[0]);
            return 2;
        }
        if (input == nullptr) {
            input = arg;
        } else if (output == nullptr) {
            output = arg;
        } else {
            std::fprintf(stderr, "rvm_rewriter: too many paths\n");
            print_usage(argv[0]);
            return 2;
        }
    }
    if (input == nullptr) {
        print_usage(argv[0]);
        return 2;
    }

    std::vector<std::uint8_t> image;
    if (!read_file(input, image)) {
        std::fprintf(stderr, "rvm_rewriter: cannot read %s\n", input);
        return 1;
    }

    PeView view{};
    if (!read_pe_view(image, view)) {
        std::fprintf(stderr, "rvm_rewriter: %s is not a PE32+ x64 image\n", input);
        return 1;
    }

    std::printf("rvm_rewriter: %s\n", input);
    std::printf("  runtime=%s sections=%u image=%u bytes base=0x%llx\n", runtime_mode_name(runtime), view.nt.FileHeader.NumberOfSections, view.nt.OptionalHeader.SizeOfImage, static_cast<unsigned long long>(view.nt.OptionalHeader.ImageBase));

    std::vector<PeSectionHeader> sections;
    if (!read_sections(image, view, sections)) {
        std::fprintf(stderr, "rvm_rewriter: section table is unreadable\n");
        return 1;
    }
    print_sections(sections);

    std::vector<RvmMarker> markers;
    find_markers(image, markers);
    unsigned unpaired = 0;
    const std::vector<RvmRegion> regions = pair_regions(markers, unpaired);
    std::printf("  %zu marker(s), %zu region(s), %u unpaired\n", markers.size(), regions.size(), unpaired);
    print_regions(regions);

    if (validate_only) {
        if (!validate_layout(image, view)) return 1;
        if (regions.empty()) {
            std::fprintf(stderr, "validate: no RvmBegin/RvmEnd region in the image\n");
            return 1;
        }
        for (std::size_t i = 0; i < regions.size(); ++i) {
            // a second rewrite of a taken-over body would read nops as guest bytes
            if (is_virtualized_body(image.data() + regions[i].begin, regions[i].end - regions[i].begin)) {
                std::fprintf(stderr, "validate: region %zu is already virtualized\n", i);
                return 1;
            }
        }
        std::printf("validate: ok (%zu region(s))\n", regions.size());
        return 0;
    }

    if (output == nullptr) {
        std::fprintf(stderr, "rvm_rewriter: no output path, nothing to write\n");
        return 2;
    }
    if (std::strcmp(input, output) == 0) {
        std::fprintf(stderr, "rvm_rewriter: refusing to overwrite %s\n", input);
        return 2;
    }

    const std::uint32_t next_rva = next_section_rva(view.nt, sections);
    std::printf("  next section rva=0x%08x, mode marker=0x%08x\n", next_rva, runtime_mode_marker(runtime));

    for (std::size_t i = 0; i < regions.size(); ++i) {
        const RegionPlan plan = plan_region(image, regions[i], static_cast<unsigned>(i));
        std::uint32_t region_rva = 0;
        if (!file_to_rva(image, view, regions[i].begin, region_rva)) {
            std::fprintf(stderr, "rvm_rewriter: region %zu is not inside a section\n", i);
            return 1;
        }
        const std::int64_t displacement = static_cast<std::int64_t>(next_rva) - static_cast<std::int64_t>(region_rva);
        std::printf("  plan %zu rva=0x%08x seed=0x%08x records=%zu rel32=%s\n", i, region_rva, plan.seed, plan.record_budget, fits_rel32(displacement) ? "fits" : "needs a stub");
        RegionShadowTable shadow;
        const char* why = nullptr;
        if (!build_region_shadow_table(image, view, regions[i], shadow, &why)) {
            std::printf("  plan %zu shadow: %s\n", i, why ? why : "unavailable");
        }
        RegionResumeMap resume;
        std::vector<std::uint8_t> resume_blob;
        if (!build_region_resume_map(image, regions[i], {}, resume, &why)) {
            std::printf("  plan %zu resume: %s\n", i, why ? why : "unavailable");
        } else if (!serialize_region_resume_map(resume, resume_blob, &why)) {
            std::printf("  plan %zu resume: %s\n", i, why ? why : "refused");
        }
        if (!resume_blob.empty() && !validate_region_resume_map(resume_blob.data(), resume_blob.size(), static_cast<std::uint32_t>(view.nt.OptionalHeader.SizeOfImage), &why)) {
            std::fprintf(stderr, "rvm_rewriter: region %zu resume map is invalid: %s\n", i, why ? why : "no reason");
            return 1;
        }
    }

    // TODO: translate each region, emit .rvm via append_pe_section, fill the native body with kVirtualizedNoopPattern
    // patch the marked call sites and write_file the result
    std::fprintf(stderr, "rvm_rewriter: translation is not implemented yet, %s not written\n", output);
    return 3;
}
