#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <random>
#include <string>
#include <utility>
#include <vector>

#pragma pack(push, 1)

struct DosHeader {
    std::uint16_t e_magic;
    std::uint16_t e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    std::uint16_t e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    std::uint16_t e_res[4], e_oemid, e_oeminfo, e_res2[10];
    std::int32_t e_lfanew;
};
static_assert(sizeof(DosHeader) == 64, "dos header is 64 bytes");

struct FileHeader {
    std::uint16_t Machine, NumberOfSections;
    std::uint32_t TimeDateStamp, PointerToSymbolTable, NumberOfSymbols;
    std::uint16_t SizeOfOptionalHeader, Characteristics;
};
static_assert(sizeof(FileHeader) == 20, "file header is 20 bytes");

struct DataDir {
    std::uint32_t VirtualAddress, Size;
};
static_assert(sizeof(DataDir) == 8, "a data directory entry is 8 bytes");

struct OptHdr64 {
    std::uint16_t Magic;
    std::uint8_t MajorLinkerVersion, MinorLinkerVersion;
    std::uint32_t SizeOfCode, SizeOfInitData, SizeOfUninitData;
    std::uint32_t AddressOfEntryPoint, BaseOfCode;
    std::uint64_t ImageBase;
    std::uint32_t SectionAlignment, FileAlignment;
    std::uint16_t MajorOSVer, MinorOSVer, MajorImageVer, MinorImageVer;
    std::uint16_t MajorSubsysVer, MinorSubsysVer;
    std::uint32_t Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
    std::uint16_t Subsystem, DllCharacteristics;
    std::uint64_t SizeOfStackReserve, SizeOfStackCommit;
    std::uint64_t SizeOfHeapReserve, SizeOfHeapCommit;
    std::uint32_t LoaderFlags, NumberOfRvaAndSizes;
    DataDir DataDir[16];
};
static_assert(sizeof(OptHdr64) == 240, "pe32+ optional header is 240 bytes");

struct NTHdrs64 {
    std::uint32_t Signature;
    FileHeader FileHeader;
    OptHdr64 OptionalHeader;
};
static_assert(sizeof(NTHdrs64) == 264, "nt headers are 264 bytes");

struct SectionHdr {
    std::uint8_t Name[8];
    union {
        std::uint32_t PhysicalAddress;
        std::uint32_t VirtualSize;
    } Misc;
    std::uint32_t VirtualAddress, SizeOfRawData, PointerToRawData;
    std::uint32_t PointerToRelocations, PointerToLinenumbers;
    std::uint16_t NumberOfRelocations, NumberOfLinenumbers;
    std::uint32_t Characteristics;
};
static_assert(sizeof(SectionHdr) == 40, "a section header is 40 bytes");

struct DebugDir {
    std::uint32_t Characteristics, TimeDateStamp;
    std::uint16_t MajorVersion, MinorVersion;
    std::uint32_t Type, SizeOfData, AddressOfRawData, PointerToRawData;
};
static_assert(sizeof(DebugDir) == 28, "image debug directory is 28 bytes");

struct TlsDir64 {
    std::uint64_t StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex;
    std::uint64_t AddressOfCallBacks;
    std::uint32_t SizeOfZeroFill, Characteristics;
};
static_assert(sizeof(TlsDir64) == 40, "tls directory 64 is 40 bytes");

#pragma pack(pop)

// pe constants this stage reads
static constexpr std::uint32_t kPeMagicMz = 0x5A4D;
static constexpr std::uint32_t kPeMagicNt = 0x00004550;
static constexpr std::uint16_t kPeMagic64 = 0x20B;
static constexpr std::uint16_t kPeMachineAmd64 = 0x8664;
static constexpr std::uint16_t kPeSubsystemNative = 1;
static constexpr std::uint16_t kFileDllFlag = 0x2000;
static constexpr std::uint16_t kFileDebugStripped = 0x0200;
static constexpr std::uint32_t kScnMemExecute = 0x20000000;
static constexpr std::uint32_t kScnMemWrite = 0x80000000;
static constexpr std::uint32_t kDirSecurity = 4;
static constexpr std::uint32_t kDirReloc = 5;
static constexpr std::uint32_t kDirDebug = 6;
static constexpr std::uint32_t kDirTls = 9;

// the restore walks the target section in kRestoreRegionSize regions, one writable at a time.
static const std::uint32_t kRestoreRegionSize = 0x10000;  // 64 kilobytes

// File I/O
static std::vector<std::uint8_t> read_file(const char* path) {
    std::vector<std::uint8_t> data;
    if (path == nullptr || *path == '\0') return data;
    std::FILE* file = std::fopen(path, "rb");
    if (file == nullptr) {
        std::fprintf(stderr, "read_file: cannot open %s\n", path);
        return data;
    }
    bool ok = std::fseek(file, 0, SEEK_END) == 0;
    const long size = ok ? std::ftell(file) : -1;
    ok = ok && size > 0;
    if (ok) ok = std::fseek(file, 0, SEEK_SET) == 0;
    if (ok) {
        try {
            data.resize(static_cast<std::size_t>(size));
        } catch (...) {
            ok = false;
        }
    }
    if (ok) {
        const std::size_t got = std::fread(data.data(), 1, data.size(), file);
        ok = got == data.size() && std::ferror(file) == 0;
    }
    if (std::fclose(file) != 0) ok = false;
    if (!ok) data.clear();
    return data;
}

// a partial file is never left behind
static bool write_file_transactional(const char* path, const std::vector<std::uint8_t>& data, bool allow_replace) {
    if (path == nullptr || *path == '\0' || data.empty()) return false;
    const std::string temporary = std::string(path) + ".packtmp";
    if (!allow_replace) {
        std::FILE* existing = std::fopen(path, "rb");
        if (existing != nullptr) {
            std::fclose(existing);
            return false;
        }
    }
    std::FILE* file = std::fopen(temporary.c_str(), "wb");
    if (file == nullptr) return false;
    const std::size_t written = std::fwrite(data.data(), 1, data.size(), file);
    const bool closed = std::fclose(file) == 0;
    if (written != data.size() || !closed) {
        std::remove(temporary.c_str());
        return false;
    }
    if (std::rename(temporary.c_str(), path) != 0) {
        std::remove(temporary.c_str());
        return false;
    }
    return true;
}

// Checked PE layout validation
struct PeLayout {
    std::size_t nt_offset = 0;
    std::size_t optional_offset = 0;
    std::size_t section_offset = 0;
    std::uint16_t section_count = 0;
};

static bool checked_add(std::size_t left, std::size_t right, std::size_t& result) {
    if (right > std::numeric_limits<std::size_t>::max() - left) return false;
    result = left + right;
    return true;
}

static bool checked_range(std::size_t offset, std::size_t length, std::size_t total) {
    return offset <= total && length <= total - offset;
}

static bool is_power_of_two(std::uint32_t value) {
    return value != 0 && (value & (value - 1)) == 0;
}

static bool align_up_u32(std::uint32_t value, std::uint32_t alignment, std::uint32_t& result) {
    if (!is_power_of_two(alignment)) return false;
    const std::uint32_t mask = alignment - 1;
    if (value > std::numeric_limits<std::uint32_t>::max() - mask) return false;
    result = (value + mask) & ~mask;
    return true;
}

static bool section_contains_rva(const SectionHdr& section, std::uint32_t rva) {
    const std::uint32_t span = section.Misc.VirtualSize > section.SizeOfRawData ? section.Misc.VirtualSize : section.SizeOfRawData;
    if (span == 0 || rva < section.VirtualAddress) return false;
    return rva - section.VirtualAddress < span;
}

static bool section_contains_raw_rva_range(const SectionHdr& section, std::uint32_t rva, std::uint32_t size) {
    if (section.SizeOfRawData == 0 || rva < section.VirtualAddress) return false;
    const std::uint64_t offset = static_cast<std::uint64_t>(rva) - section.VirtualAddress;
    return offset <= section.SizeOfRawData && static_cast<std::uint64_t>(size) <= section.SizeOfRawData - offset;
}

static bool validate_pe_layout(const std::vector<std::uint8_t>& img, PeLayout* layout, bool require_amd64, const char* context) {
    const auto fail = [context](const char* reason) {
        std::fprintf(stderr, "Error: invalid PE (%s)\n  %s\n", context != nullptr && *context != '\0' ? context : "image", reason);
        return false;
    };

    if (img.size() < sizeof(DosHeader)) return fail("dos header is truncated");
    DosHeader dos{};
    std::memcpy(&dos, img.data(), sizeof(dos));
    if (dos.e_magic != kPeMagicMz) return fail("missing MZ signature");
    if (dos.e_lfanew < 0) return fail("negative e_lfanew");

    const std::size_t nt_offset = static_cast<std::size_t>(dos.e_lfanew);
    if (!checked_range(nt_offset, sizeof(NTHdrs64), img.size())) return fail("nt headers are truncated or outside the file");
    NTHdrs64 nt{};
    std::memcpy(&nt, img.data() + nt_offset, sizeof(nt));
    if (nt.Signature != kPeMagicNt) return fail("missing PE signature");
    if (require_amd64 && nt.FileHeader.Machine != kPeMachineAmd64) return fail("only IMAGE_FILE_MACHINE_AMD64 is supported");
    if (nt.FileHeader.NumberOfSections == 0) return fail("PE contains no sections");
    if (nt.FileHeader.SizeOfOptionalHeader < sizeof(OptHdr64)) return fail("optional header is truncated");

    std::size_t optional_offset = 0;
    if (!checked_add(nt_offset, sizeof(std::uint32_t) + sizeof(FileHeader), optional_offset) || !checked_range(optional_offset, nt.FileHeader.SizeOfOptionalHeader, img.size())) return fail("optional header extends past end of file");
    const OptHdr64& optional = nt.OptionalHeader;
    if (optional.Magic != kPeMagic64) return fail("pe32+ optional header required");
    if (optional.NumberOfRvaAndSizes > 16) return fail("invalid data-directory count");
    if (!is_power_of_two(optional.FileAlignment) || optional.FileAlignment > 0x10000u) return fail("invalid FileAlignment");
    if (!is_power_of_two(optional.SectionAlignment) || optional.SectionAlignment < optional.FileAlignment) return fail("invalid SectionAlignment");
    if (optional.SizeOfHeaders == 0 || optional.SizeOfHeaders > img.size() || (optional.SizeOfHeaders & (optional.FileAlignment - 1)) != 0) return fail("invalid SizeOfHeaders");
    if (optional.SizeOfImage == 0 || optional.SizeOfImage < optional.SizeOfHeaders) return fail("invalid SizeOfImage");

    std::size_t section_offset = 0;
    if (!checked_add(optional_offset, nt.FileHeader.SizeOfOptionalHeader, section_offset)) return fail("section table offset overflow");
    const std::size_t section_bytes = static_cast<std::size_t>(nt.FileHeader.NumberOfSections) * sizeof(SectionHdr);
    if (!checked_range(section_offset, section_bytes, img.size()) || section_offset > optional.SizeOfHeaders || section_bytes > optional.SizeOfHeaders - section_offset) return fail("section table is truncated or exceeds PE headers");

    const SectionHdr* sections = reinterpret_cast<const SectionHdr*>(img.data() + section_offset);
    std::uint32_t max_image_end = optional.SizeOfHeaders;
    for (std::uint16_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        const SectionHdr& section = sections[i];
        const std::uint32_t span = section.Misc.VirtualSize > section.SizeOfRawData ? section.Misc.VirtualSize : section.SizeOfRawData;
        if (span == 0) return fail("section has no virtual or raw size");
        if ((section.VirtualAddress & (optional.SectionAlignment - 1)) != 0) return fail("section RVA is not aligned");
        if (section.SizeOfRawData != 0) {
            if ((section.PointerToRawData & (optional.FileAlignment - 1)) != 0 || section.PointerToRawData < optional.SizeOfHeaders || !checked_range(section.PointerToRawData, section.SizeOfRawData, img.size())) return fail("section raw range is invalid");
        }
        const std::uint64_t virtual_end = static_cast<std::uint64_t>(section.VirtualAddress) + span;
        if (virtual_end > std::numeric_limits<std::uint32_t>::max()) return fail("section virtual range overflows");
        if (virtual_end > max_image_end) max_image_end = static_cast<std::uint32_t>(virtual_end);

        // TODO: the real stage also rejects overlapping raw and virtual ranges of every pair
        if (i > 0 && section.VirtualAddress < sections[i - 1].VirtualAddress) return fail("sections are not ordered by rva");
    }

    std::uint32_t aligned_image_end = 0;
    if (!align_up_u32(max_image_end, optional.SectionAlignment, aligned_image_end) || optional.SizeOfImage < aligned_image_end) return fail("SizeOfImage does not cover all sections");

    for (std::uint16_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        if (sections[i].VirtualAddress < optional.SizeOfHeaders) return fail("section virtual range overlaps PE headers");
    }

    if (layout != nullptr) {
        layout->nt_offset = nt_offset;
        layout->optional_offset = optional_offset;
        layout->section_offset = section_offset;
        layout->section_count = nt.FileHeader.NumberOfSections;
    }
    return true;
}

static bool validate_pe_directories(const std::vector<std::uint8_t>& img, const PeLayout& layout, const char* context) {
    if (!checked_range(layout.nt_offset, sizeof(NTHdrs64), img.size())) return false;
    NTHdrs64 nt{};
    std::memcpy(&nt, img.data() + layout.nt_offset, sizeof(nt));
    const SectionHdr* sections = reinterpret_cast<const SectionHdr*>(img.data() + layout.section_offset);
    const auto fail = [context](std::uint32_t index, const char* reason) {
        std::fprintf(stderr, "Error: invalid PE (%s)\n  data directory %u: %s\n", context != nullptr ? context : "layout", index, reason);
        return false;
    };

    for (std::uint32_t i = 0; i < nt.OptionalHeader.NumberOfRvaAndSizes; ++i) {
        const DataDir& directory = nt.OptionalHeader.DataDir[i];
        const bool has_rva = directory.VirtualAddress != 0;
        const bool has_size = directory.Size != 0;
        if (has_rva != has_size) return fail(i, "rva and size must both be zero or both be nonzero");
        if (!has_rva) continue;

        // holds a file offset not an rva
        if (i == kDirSecurity) {
            if (!checked_range(directory.VirtualAddress, directory.Size, img.size())) return fail(i, "security directory file range is outside the image");
            continue;
        }

        bool mapped = false;
        for (std::uint16_t s = 0; s < layout.section_count; ++s) {
            if (section_contains_raw_rva_range(sections[s], directory.VirtualAddress, directory.Size)) {
                mapped = true;
                break;
            }
        }
        if (!mapped) return fail(i, "rva range is not fully backed by one section");
    }
    return true;
}

static bool validate_tls_callbacks_mapped(const std::vector<std::uint8_t>& img, const char* context) {
    PeLayout layout;
    if (!validate_pe_layout(img, &layout, true, context)) return false;
    NTHdrs64 nt{};
    std::memcpy(&nt, img.data() + layout.nt_offset, sizeof(nt));
    const SectionHdr* sections = reinterpret_cast<const SectionHdr*>(img.data() + layout.section_offset);
    if (nt.OptionalHeader.NumberOfRvaAndSizes <= kDirTls || nt.OptionalHeader.DataDir[kDirTls].VirtualAddress == 0) return true;

    const std::uint32_t tls_rva = nt.OptionalHeader.DataDir[kDirTls].VirtualAddress;
    const TlsDir64* tls = nullptr;
    for (std::uint16_t i = 0; i < layout.section_count; ++i) {
        if (!section_contains_raw_rva_range(sections[i], tls_rva, sizeof(TlsDir64))) continue;
        const std::size_t off = static_cast<std::size_t>(sections[i].PointerToRawData) + (tls_rva - sections[i].VirtualAddress);
        if (!checked_range(off, sizeof(TlsDir64), img.size())) break;
        tls = reinterpret_cast<const TlsDir64*>(img.data() + off);
        break;
    }
    if (tls == nullptr || tls->AddressOfCallBacks == 0) {
        std::fprintf(stderr, "Error: invalid PE (%s)\n  tls callback array is unavailable\n", context != nullptr ? context : "output");
        return false;
    }

    const std::uint64_t image_base = nt.OptionalHeader.ImageBase;
    if (tls->AddressOfCallBacks < image_base) {
        std::fprintf(stderr, "Error: invalid PE (%s)\n  tls callback VA underflows image base\n", context != nullptr ? context : "output");
        return false;
    }
    if (tls->AddressOfCallBacks - image_base > UINT32_MAX) {
        std::fprintf(stderr, "Error: invalid PE (%s)\n  tls callback array rva overflows\n", context != nullptr ? context : "output");
        return false;
    }
    const std::uint32_t callbacks_rva = static_cast<std::uint32_t>(tls->AddressOfCallBacks - image_base);

    // TODO: walk the array to its zero terminator and require every entry executable
    bool mapped = false;
    for (std::uint16_t i = 0; i < layout.section_count; ++i) {
        if (section_contains_raw_rva_range(sections[i], callbacks_rva, sizeof(std::uint64_t))) {
            mapped = true;
            break;
        }
    }
    if (!mapped) {
        std::fprintf(stderr, "Error: invalid PE (%s)\n  tls callback array is not file-backed\n", context != nullptr ? context : "output");
        return false;
    }
    return true;
}

static bool validate_pe_output(const std::vector<std::uint8_t>& img) {
    PeLayout layout;
    if (!validate_pe_layout(img, &layout, true, "output")) return false;
    if (!validate_pe_directories(img, layout, "output")) return false;
    NTHdrs64 nt{};
    std::memcpy(&nt, img.data() + layout.nt_offset, sizeof(nt));
    const SectionHdr* sections = reinterpret_cast<const SectionHdr*>(img.data() + layout.section_offset);
    bool entry_point_mapped = false;
    for (std::uint16_t i = 0; i < layout.section_count; ++i) {
        if (!section_contains_rva(sections[i], nt.OptionalHeader.AddressOfEntryPoint)) continue;
        entry_point_mapped = (sections[i].Characteristics & kScnMemExecute) != 0;
        break;
    }
    if (!entry_point_mapped) {
        std::fprintf(stderr, "Error: invalid PE (output)\n  entry point is not in executable section\n");
        return false;
    }
    return validate_tls_callbacks_mapped(img, "output");
}

static bool paths_alias(const char* input_path, const char* output_path) {
    if (input_path == nullptr || output_path == nullptr || *input_path == '\0' || *output_path == '\0') return true;
    try {
        const std::filesystem::path input(input_path);
        const std::filesystem::path output(output_path);
        std::error_code ec;
        if (std::filesystem::exists(output, ec) && !ec && std::filesystem::equivalent(input, output, ec) && !ec) return true;
        const auto input_abs = std::filesystem::absolute(input, ec).lexically_normal();
        if (ec) return true;
        const auto output_abs = std::filesystem::absolute(output, ec).lexically_normal();
        if (ec) return true;
        return input_abs == output_abs;
    } catch (...) {
        return true;
    }
}

// Anti static analysis helpers

// Random printable 8 byte section name
static void make_section_name(std::uint8_t name[8], std::uint32_t seed) {
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    constexpr std::uint32_t alphabet_size = static_cast<std::uint32_t>(sizeof(alphabet) - 1);
    std::uint32_t state = seed ^ 0x9E3779B9u;
    for (std::size_t i = 0; i < 8; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        name[i] = static_cast<std::uint8_t>(alphabet[state % alphabet_size]);
    }
}

static std::uint64_t payload_size_class(std::uint64_t need) {
    constexpr std::uint64_t kMinClass = 4096ull;
    constexpr std::uint64_t kMaxClass = 256ull * 1024ull * 1024ull;
    if (need == 0) return kMinClass;
    if (need > kMaxClass) return 0;
    std::uint64_t cls = kMinClass;
    while (cls < need) {
        if (cls > kMaxClass / 2) return kMaxClass;
        cls <<= 1;
    }
    return cls;
}

// Per image key/nonce entropy
static bool fill_build_random(std::uint8_t* out, std::size_t len, std::uint32_t extra_seed) {
    if (out == nullptr || len == 0) return false;
    try {
        std::random_device random;
        for (std::size_t i = 0; i < len; ++i)
            out[i] = static_cast<std::uint8_t>(random());
    } catch (...) {
        return false;
    }
    if (extra_seed != 0) {
        std::uint32_t state = extra_seed ^ 0x9E3779B9u;
        for (std::size_t i = 0; i < len; ++i) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            out[i] ^= static_cast<std::uint8_t>(state >> ((i & 3u) * 8u));
        }
    }
    return true;
}

static void fill_decode_filler(std::uint8_t* dst, std::uint32_t size) {
    static const std::uint8_t block[12] = {
        0x48, 0x89, 0xC0,  // mov rax, rax
        0x90,  // nop
        0xEB, 0x00,  // jmp short +0
        0x66, 0x90,  // xchg ax, ax
        0x48, 0x8D, 0x40, 0x00  // lea rax, [rax+0]
    };
    const std::uint32_t whole = size / sizeof(block);
    for (std::uint32_t b = 0; b < whole; ++b) {
        std::memcpy(dst + static_cast<std::size_t>(b) * sizeof(block), block, sizeof(block));
    }
    std::memset(dst + static_cast<std::size_t>(whole) * sizeof(block), 0x90, size - static_cast<std::size_t>(whole) * sizeof(block));
}

struct Options {
    const char* input_path = nullptr;
    const char* output_path = nullptr;
    bool encrypt = true;
    bool anti_debug = true;
    bool obfuscate_jump = true;
    bool stub_diversity = true;
    bool size_class = true;
    std::uint64_t pad_plaintext = 0;
    int decoy_sections = -1;
    std::uint32_t decode_decoy_bytes = 0;
    std::uint32_t decode_decoy_switches = 0;
    std::uint32_t exception_inflation = 0;
    // per build identity written into the first decoy section
    const char* watermark = nullptr;
    int tail_jump_index = -1;
    int pack_sections = 0;
    std::vector<std::string> pack_exclude;
    // {rva,size} ranges to leave alone (--pack-exclude-rva) for loader-read data outside any directory.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pack_exclude_ranges;
    bool integrity = true;
    bool key_binding = true;
    // bound restored native-code plaintext to N image pages (0 = off)
    std::uint32_t paged_restore = 0;
    bool print_restore_key = false;
    bool force = false;
    bool force_insecure = false;
    bool verbose = false;
    std::uint32_t key_seed = 0;
    const char* unknown_flag = nullptr;
};

static void print_usage() {
    std::fprintf(stderr,
                 "AegisVM Packer (scratch note)\n"
                 "Usage: aegispacker input.exe -o output.exe [options]\n"
                 "\n"
                 "Options:\n"
                 "  -o PATH            Output file path (required)\n"
                 "  --no-encrypt       Disable encryption (plain copy)\n"
                 "  --no-anti-debug    Disable anti-debug\n"
                 "  --no-obfuscate     Plain jmp to OEP\n"
                 "  --no-integrity     Disable restore-time authentication\n"
                 "  --no-size-class    Emit the exact payload length\n"
                 "  --pad-plaintext=N  Add N diagnostic bytes to the plaintext extent\n"
                 "  --decoy-sections=N Emit exactly N decoy sections\n"
                 "  --watermark=NAME   Write a build id into a decoy section\n"
                 "  --pack-sections=text|all\n"
                 "  --pack-exclude=NAME[,NAME...]\n"
                 "  --pack-exclude-rva=RVA:SIZE\n"
                 "                     Leave this byte range unabsorbed even under `all`\n"
                 "  --key=HEX          Additional test entropy\n"
                 "  --force            Allow replacement of an existing output file\n"
                 "  --force-insecure   Acknowledge disabling encryption or anti-debugging\n"
                 "  --verbose          Verbose output\n");
}

static std::uint32_t parse_u32_flag(const char* text, bool& ok) {
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text, &end, 0);
    ok = end != nullptr && end != text && *end == '\0' && value <= UINT32_MAX;
    return static_cast<std::uint32_t>(value);
}

static Options parse_args(int argc, char** argv) {
    Options opts;
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (std::strcmp(arg, "-o") == 0 && i + 1 < argc) {
            opts.output_path = argv[++i];
        } else if (std::strcmp(arg, "--encrypt") == 0) {
            opts.encrypt = true;
        } else if (std::strcmp(arg, "--no-encrypt") == 0) {
            opts.encrypt = false;
        } else if (std::strcmp(arg, "--no-anti-debug") == 0) {
            opts.anti_debug = false;
        } else if (std::strcmp(arg, "--no-obfuscate") == 0) {
            opts.obfuscate_jump = false;
        } else if (std::strcmp(arg, "--no-integrity") == 0) {
            opts.integrity = false;
        } else if (std::strcmp(arg, "--no-size-class") == 0) {
            opts.size_class = false;
        } else if (std::strcmp(arg, "--force") == 0) {
            opts.force = true;
        } else if (std::strcmp(arg, "--force-insecure") == 0) {
            opts.force_insecure = true;
        } else if (std::strcmp(arg, "--verbose") == 0) {
            opts.verbose = true;
        } else if (std::strncmp(arg, "--pad-plaintext=", 16) == 0) {
            bool ok = false;
            const std::uint32_t value = parse_u32_flag(arg + 16, ok);
            if (ok && value <= 64u * 1024u * 1024u)
                opts.pad_plaintext = value;
            else if (opts.unknown_flag == nullptr)
                opts.unknown_flag = arg;
        } else if (std::strncmp(arg, "--decoy-sections=", 17) == 0) {
            const long value = std::strtol(arg + 17, nullptr, 10);
            if (value >= 0 && value <= 16)
                opts.decoy_sections = static_cast<int>(value);
            else if (opts.unknown_flag == nullptr)
                opts.unknown_flag = arg;
        } else if (std::strncmp(arg, "--watermark=", 12) == 0) {
            const char* name = arg + 12;
            const std::size_t len = std::strlen(name);
            // 16 byte id with a terminating zero: 15 printable bytes is the whole budget.
            bool ok = len > 0 && len <= 15;
            for (std::size_t c = 0; ok && c < len; ++c)
                ok = name[c] >= 0x20 && name[c] < 0x7F;
            if (ok)
                opts.watermark = name;
            else if (opts.unknown_flag == nullptr)
                opts.unknown_flag = arg;
        } else if (std::strncmp(arg, "--pack-sections=", 16) == 0) {
            const char* value = arg + 16;
            if (std::strcmp(value, "text") == 0)
                opts.pack_sections = 0;
            else if (std::strcmp(value, "all") == 0)
                opts.pack_sections = 1;
            else if (opts.unknown_flag == nullptr)
                opts.unknown_flag = arg;
        } else if (std::strncmp(arg, "--pack-exclude=", 15) == 0) {
            std::string list(arg + 15);
            std::size_t start = 0;
            while (start <= list.size()) {
                const std::size_t comma = list.find(',', start);
                const std::string name = list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
                if (!name.empty()) opts.pack_exclude.push_back(name);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
            if (opts.pack_exclude.empty() && opts.unknown_flag == nullptr) opts.unknown_flag = arg;
        } else if (std::strncmp(arg, "--pack-exclude-rva=", 19) == 0) {
            const char* text = arg + 19;
            char* end = nullptr;
            const unsigned long long rva = std::strtoull(text, &end, 0);
            unsigned long long size = 0;
            bool ok = end != nullptr && end != text && *end == ':';
            if (ok) {
                const char* size_text = end + 1;
                size = std::strtoull(size_text, &end, 0);
                ok = end != nullptr && end != size_text && *end == '\0';
            }
            if (!ok || rva == 0 || size == 0 || rva > UINT32_MAX || size > UINT32_MAX) {
                if (opts.unknown_flag == nullptr) opts.unknown_flag = arg;
            } else {
                opts.pack_exclude_ranges.emplace_back(static_cast<std::uint32_t>(rva), static_cast<std::uint32_t>(size));
            }
        } else if (std::strncmp(arg, "--key=", 6) == 0) {
            opts.key_seed = static_cast<std::uint32_t>(std::strtoul(arg + 6, nullptr, 16));
        } else if (arg[0] != '-') {
            opts.input_path = arg;
        } else if (opts.unknown_flag == nullptr) {
            // TODO: --tail-jump, --print-restore-key and the rest
            opts.unknown_flag = arg;
        }
    }
    return opts;
}

static bool strip_debug_directory(std::vector<std::uint8_t>& img, const PeLayout& layout) {
    if (!checked_range(layout.nt_offset, sizeof(NTHdrs64), img.size())) {
        std::fprintf(stderr, "Error: PE headers are outside the image\n");
        return false;
    }
    NTHdrs64* nt = reinterpret_cast<NTHdrs64*>(img.data() + layout.nt_offset);
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= kDirDebug) return true;

    DataDir& directory = nt->OptionalHeader.DataDir[kDirDebug];
    const std::uint32_t dir_rva = directory.VirtualAddress;
    const std::uint32_t dir_size = directory.Size;
    if (dir_rva == 0 && dir_size == 0) return true;
    if (dir_rva == 0 || dir_size == 0) {
        std::fprintf(stderr, "Error: input debug directory is half-empty\n");
        return false;
    }

    const SectionHdr* sections = reinterpret_cast<const SectionHdr*>(img.data() + layout.section_offset);
    for (std::uint16_t i = 0; i < layout.section_count; ++i) {
        if (!section_contains_raw_rva_range(sections[i], dir_rva, dir_size)) continue;
        const std::size_t dir_off = static_cast<std::size_t>(sections[i].PointerToRawData) + (dir_rva - sections[i].VirtualAddress);
        if (!checked_range(dir_off, dir_size, img.size())) {
            std::fprintf(stderr, "Error: input debug directory is outside raw section data\n");
            return false;
        }
        if (dir_size % sizeof(DebugDir) != 0) {
            std::fprintf(stderr, "Error: input debug directory has a partial entry\n");
            return false;
        }
        for (std::size_t entry_index = 0; entry_index < dir_size / sizeof(DebugDir); ++entry_index) {
            DebugDir entry{};
            std::memcpy(&entry, img.data() + dir_off + entry_index * sizeof(DebugDir), sizeof(entry));
            if (entry.PointerToRawData != 0 && entry.SizeOfData != 0 && checked_range(entry.PointerToRawData, entry.SizeOfData, img.size())) {
                std::memset(img.data() + entry.PointerToRawData, 0, entry.SizeOfData);
            }
        }
        std::memset(img.data() + dir_off, 0, dir_size);
        directory.VirtualAddress = 0;
        directory.Size = 0;
        nt->FileHeader.Characteristics |= kFileDebugStripped;
        return true;
    }
    std::fprintf(stderr, "Error: input debug directory is outside its sections\n");
    return false;
}

// the section the restore takes over.text when it is executable and not writable
static SectionHdr* pick_target_section(SectionHdr* sections, std::uint16_t count) {
    for (std::uint16_t i = 0; i < count; ++i) {
        char name[9] = {};
        std::memcpy(name, sections[i].Name, 8);
        if ((sections[i].Characteristics & kScnMemExecute) != 0 && (sections[i].Characteristics & kScnMemWrite) == 0 && std::strcmp(name, ".text") == 0) return &sections[i];
    }
    SectionHdr* best = nullptr;
    std::uint64_t best_size = 0;
    for (std::uint16_t i = 0; i < count; ++i) {
        const bool executable = (sections[i].Characteristics & kScnMemExecute) != 0;
        const bool writable = (sections[i].Characteristics & kScnMemWrite) != 0;
        const std::uint32_t size = std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (executable && !writable && size > best_size) {
            best = &sections[i];
            best_size = size;
        }
    }
    return best;
}

// the ranges the loader reads before the entry point runs, so all must leave them alone
static bool pack_excluded(const Options& opts, const char* name) {
    for (const std::string& excluded : opts.pack_exclude) {
        if (excluded == name) return true;
    }
    return false;
}

bool pack_executable(std::vector<std::uint8_t>& img, const Options& opts) {
    PeLayout input_layout;
    if (!validate_pe_layout(img, &input_layout, true, "input")) return false;
    if (!validate_pe_directories(img, input_layout, "input")) return false;

    NTHdrs64* nt = reinterpret_cast<NTHdrs64*>(img.data() + input_layout.nt_offset);
    SectionHdr* sections = reinterpret_cast<SectionHdr*>(img.data() + input_layout.section_offset);
    const std::uint16_t nsecs = input_layout.section_count;

    if (nt->OptionalHeader.Subsystem == kPeSubsystemNative) {
        std::fprintf(stderr,
                     "Error: input is a kernel image (IMAGE_SUBSYSTEM_NATIVE); packing "
                     ".sys files is not supported\n");
        return false;
    }
    if ((nt->FileHeader.Characteristics & kFileDllFlag) != 0) {
        std::fprintf(stderr,
                     "Error: input is a DLL; the OEP move and the restore stub assume a "
                     "process entry point\n");
        return false;
    }

    if (!strip_debug_directory(img, input_layout)) return false;
    {
        std::uint8_t stamp_bytes[4] = {};
        if (!fill_build_random(stamp_bytes, sizeof(stamp_bytes), opts.key_seed ^ 0x31D70000u)) {
            std::fprintf(stderr, "Error: build timestamp entropy failed\n");
            return false;
        }
        std::uint32_t stamp = static_cast<std::uint32_t>(stamp_bytes[0]) | (static_cast<std::uint32_t>(stamp_bytes[1]) << 8) | (static_cast<std::uint32_t>(stamp_bytes[2]) << 16) | (static_cast<std::uint32_t>(stamp_bytes[3]) << 24);
        if (stamp == nt->FileHeader.TimeDateStamp) stamp ^= 1u;
        nt->FileHeader.TimeDateStamp = stamp;
    }

    const std::uint32_t original_oep = nt->OptionalHeader.AddressOfEntryPoint;
    const std::uint64_t image_base = nt->OptionalHeader.ImageBase;
    if (opts.verbose) std::printf("Input: %u sections, OEP=0x%08X, ImageBase=0x%016llX, mode=%s\n", nsecs, original_oep, static_cast<unsigned long long>(image_base), opts.pack_sections == 1 ? "all" : "text");

    SectionHdr* target = pick_target_section(sections, nsecs);
    if (target == nullptr) {
        std::fprintf(stderr, "Error: no suitable executable application section found\n");
        return false;
    }
    {
        char name[9] = {};
        std::memcpy(name, target->Name, 8);
        const std::uint32_t span = std::max(target->Misc.VirtualSize, target->SizeOfRawData);
        if (opts.verbose) std::printf("Target: '%.8s' rva=0x%08X size=%u regions=%u%s\n", name, target->VirtualAddress, span, span / kRestoreRegionSize + 1, pack_excluded(opts, name) ? " (excluded, refusing)" : "");
        if (pack_excluded(opts, name)) {
            std::fprintf(stderr, "Error: the target section is also in --pack-exclude\n");
            return false;
        }
    }

    // the relocation directory is read again after the payload moves, so it must be sound
    if (nt->OptionalHeader.NumberOfRvaAndSizes > kDirReloc) {
        const DataDir& reloc = nt->OptionalHeader.DataDir[kDirReloc];
        if ((reloc.VirtualAddress == 0) != (reloc.Size == 0)) {
            std::fprintf(stderr, "Error: relocation directory has inconsistent rva/size\n");
            return false;
        }
        if (reloc.VirtualAddress != 0) {
            bool backed = false;
            for (std::uint16_t i = 0; i < nsecs; ++i) {
                if (section_contains_raw_rva_range(sections[i], reloc.VirtualAddress, reloc.Size)) {
                    backed = true;
                    break;
                }
            }
            if (!backed) {
                std::fprintf(stderr, "Error: base relocation data is not file-backed\n");
                return false;
            }
        }
    }

    // callbacks run before the restore stub for obvious reasons
    if (nt->OptionalHeader.NumberOfRvaAndSizes > kDirTls) {
        const DataDir& tls_dir = nt->OptionalHeader.DataDir[kDirTls];
        if ((tls_dir.VirtualAddress == 0) != (tls_dir.Size == 0)) {
            std::fprintf(stderr, "Error: TLS directory has inconsistent rva/size\n");
            return false;
        }
        if (tls_dir.VirtualAddress != 0) {
            if (tls_dir.Size < sizeof(TlsDir64)) {
                std::fprintf(stderr, "Error: TLS directory is too small\n");
                return false;
            }
            const TlsDir64* tls = nullptr;
            for (std::uint16_t i = 0; i < nsecs; ++i) {
                if (!section_contains_raw_rva_range(sections[i], tls_dir.VirtualAddress, sizeof(TlsDir64))) continue;
                const std::size_t off = static_cast<std::size_t>(sections[i].PointerToRawData) + (tls_dir.VirtualAddress - sections[i].VirtualAddress);
                if (!checked_range(off, sizeof(TlsDir64), img.size())) break;
                tls = reinterpret_cast<const TlsDir64*>(img.data() + off);
                break;
            }
            if (tls == nullptr || tls->AddressOfCallBacks < image_base || tls->AddressOfCallBacks - image_base > UINT32_MAX) {
                std::fprintf(stderr, "Error: TLS callback VA is invalid\n");
                return false;
            }
            // TODO: copy the raw data template when it lives in the absorbed section
        }
    }

    const std::uint64_t payload_plain = static_cast<std::uint64_t>(std::max(target->Misc.VirtualSize, target->SizeOfRawData)) + opts.pad_plaintext;
    const std::uint64_t payload_class = opts.size_class ? payload_size_class(payload_plain) : payload_plain;
    if (payload_class == 0) {
        std::fprintf(stderr, "Error: payload does not fit a size class\n");
        return false;
    }
    std::uint8_t decoy_name[8] = {};
    make_section_name(decoy_name, opts.key_seed ^ 0x5EC7104u);
    if (opts.verbose) {
        std::printf("Payload: plaintext=%llu class=%llu decoy-name=%.8s\n", static_cast<unsigned long long>(payload_plain), static_cast<unsigned long long>(payload_class), reinterpret_cast<const char*>(decoy_name));
    }

    // TODO: encrypt the absorbed bytes, append the payload section & emit the restore stub with the anti-debug bloc
    std::fprintf(stderr, "aegispacker: packing is not implemented yet\n");
    return false;
}

// memory-protection state, rewritten by the packer after it changes layout
struct MpStateView {
    mp_state* state = nullptr;
    mp_u64 block_size = 0;
    const mp_u8* salt = nullptr;
    uint32_t header_size = 0;
};

// dig through the PE looking for the memory protection state
static bool find_mp_state(std::vector<uint8_t>& img, MpStateView& out) {
    if (img.size() < sizeof(DosHeader)) return false;
    DOSHeader* dos = reinterpret_cast<DOSHeader*>(img.data());
    if (dos->e_magic != 0x5A4D) return false;
    if (dos->e_lfanew <= 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(NTHdrs64) > img.size()) return false;
    NTHdrs64* nt = reinterpret_cast<NTHdrs64*>(img.data() + dos->e_lfanew);
    SectionHdr* secs = reinterpret_cast<SectionHdr*>(reinterpret_cast<uint8_t*>(&nt->OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
    const uint16_t nsecs = nt->FileHeader.NumberOfSections;
    const auto find_section = [secs, nsecs](const char* name) -> SectionHdr* {
        const size_t len = std::strlen(name);
        for (uint16_t i = 0; i < nsecs; ++i) {
            if (std::memcmp(secs[i].Name, name, len) == 0) return &secs[i];
        }
        return nullptr;
    };

    SectionHdr* aegisd = find_section(".aegisd");
    if (!aegisd) return true;  // not a protected image: nothing to refresh
    if (aegisd->PointerToRawData == 0 || static_cast<size_t>(aegisd->PointerToRawData) + aegisd->SizeOfRawData > img.size()) return false;
    auto* st = reinterpret_cast<mp_state*>(img.data() + aegisd->PointerToRawData);
    if (st->version != MP_STATE_VERSION) return false;
    // guard-only images carry no verifier and no header slice or file table
    if ((st->flags & MP_FLAG_ENABLED) == 0u) return true;
    if (st->slice_count == 0u || st->slice_count > 4096u || st->caller_count > 4096u || st->file_count > 64u || st->page_count > MP_MAX_PAGES) return false;
    const mp_u64 block_size = mp_state_block_size(st->slice_count, st->caller_count, st->file_count, st->page_count);
    if (block_size > aegisd->SizeOfRawData) return false;

    SectionHdr* aegis = find_section(".aegis");
    if (!aegis || st->salt_rva < aegis->VirtualAddress) return false;
    const uint64_t salt_delta = st->salt_rva - aegis->VirtualAddress;
    if (salt_delta + 16u > aegis->SizeOfRawData) return false;
    const mp_u8* salt = img.data() + aegis->PointerToRawData + salt_delta;

    const uint32_t header_size = nt->OptionalHeader.SizeOfHeaders;
    if (header_size < 0x40u || header_size > img.size()) return false;

    out.state = st;
    out.block_size = block_size;
    out.salt = salt;
    out.header_size = header_size;
    return true;
}

static bool refresh_mp_header_slice(std::vector<uint8_t>& img) {
    MpStateView v;
    if (!find_mp_state(img, v)) return false;
    if (v.state == nullptr) return true;
    if (!mp_refresh_header_slice(reinterpret_cast<mp_u8*>(v.state), v.block_size, img.data(), v.header_size, v.salt)) {
        std::fprintf(stderr,
                     "Error: memory-protection header refresh failed "
                     "(malformed state or salt)\n");
        return false;
    }
    return true;
}

// refresh the file table
static bool refresh_mp_file_table(std::vector<uint8_t>& img) {
    MpStateView v;
    if (!find_mp_state(img, v)) return false;
    if (v.state == nullptr || v.state->file_count == 0u) return true;
    if (!mp_refresh_file_table(reinterpret_cast<mp_u8*>(v.state), v.block_size, img.data(), static_cast<mp_u64>(img.size()), v.salt)) {
        std::fprintf(stderr,
                     "Error: memory-protection on-disk file refresh failed "
                     "(malformed state)\n");
        return false;
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    const Options opts = parse_args(argc, argv);
    if (opts.unknown_flag != nullptr) {
        std::fprintf(stderr, "Error: unknown option '%s'\n", opts.unknown_flag);
        print_usage();
        return 1;
    }
    if (opts.input_path == nullptr || opts.output_path == nullptr) {
        std::fprintf(stderr, "Error: input and output required\n");
        print_usage();
        return 1;
    }
    if (paths_alias(opts.input_path, opts.output_path)) {
        std::fprintf(stderr, "Error: input and output paths must not alias\n");
        return 1;
    }
    if ((!opts.encrypt || !opts.anti_debug) && !opts.force_insecure) {
        std::fprintf(stderr,
                     "Error: disabling encryption or anti-debugging requires "
                     "--force-insecure\n");
        return 1;
    }
    if (!opts.force) {
        std::FILE* existing = std::fopen(opts.output_path, "rb");
        if (existing != nullptr) {
            std::fclose(existing);
            std::fprintf(stderr, "Error: output already exists (use --force)\n");
            return 1;
        }
    }

    std::vector<std::uint8_t> img = read_file(opts.input_path);
    if (img.empty()) {
        std::fprintf(stderr, "Error: read failed\n");
        return 1;
    }
    if (opts.verbose) std::printf("Read: %zu bytes\n", img.size());
    if (!pack_executable(img, opts)) {
        std::fprintf(stderr, "Error: pack failed\n");
        return 1;
    }
    if (!refresh_mp_header_slice(img)) {
        std::fprintf(stderr, "Error: memory-protection header refresh failed\n");
        return 1;
    }
    // the ranges the runtime hashes at startup are file ranges this stage just rewrote
    if (!refresh_mp_file_table(img)) {
        std::fprintf(stderr, "Error: memory-protection on-disk file refresh failed\n");
        return 1;
    }
    if (!validate_pe_output(img)) {
        std::fprintf(stderr, "Error: refusing to write invalid packed PE\n");
        return 1;
    }
    if (!write_file_transactional(opts.output_path, img, opts.force)) {
        std::fprintf(stderr, "Error: transactional write failed\n");
        return 1;
    }
    std::printf("Packed: %s -> %s (%zu bytes)\n", opts.input_path, opts.output_path, img.size());
    return 0;
}

// TODO: chacha20 and poly1305 restore path, key binding over the emitted blobs
// TODO: restore stub emission, tail-jump pool, obfuscated OEP
// TODO: decoy sections, watermark, exception inflation, decode decoy
// TODO: debug directory strip is done; the memory-protection state refresh is not
