#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

    struct RvmMarker {
        std::size_t offset = 0;  // RVA
        bool begin = true;
    };

    struct RvmRegion {
        std::size_t begin = 0;
        std::size_t end = 0;
    };

    bool read_file(const char* path, std::vector<std::uint8_t>& out) {
        std::FILE* file = std::fopen(path, "rb");
        if (file == nullptr) return false;
        if (std::fseek(file, 0, SEEK_END) != 0) {
            std::fclose(file);
            return false;
        }
        const long size = std::ftell(file);
        if (size <= 0 || std::fseek(file, 0, SEEK_SET) != 0) {
            std::fclose(file);
            return false;
        }
        out.resize(static_cast<std::size_t>(size));
        const std::size_t read = std::fread(out.data(), 1, out.size(), file);
        std::fclose(file);
        return read == out.size();
    }

    // TODO: decode call sites via the import table
    void find_markers(const std::vector<std::uint8_t>& image,
        std::vector<RvmMarker>& markers) {
        static const char kBegin[] = "RvmBegin";
        static const char kEnd[] = "RvmEnd";
        const auto search = [&image](const char* needle, bool begin) {
            std::vector<RvmMarker> found;
            const std::size_t length = std::strlen(needle);
            for (std::size_t i = 0; i + length <= image.size(); ++i) {
                if (std::memcmp(image.data() + i, needle, length) == 0)
                    found.push_back(RvmMarker{ i, begin });
            }
            return found;
            };
        const std::vector<RvmMarker> begins = search(kBegin, true);
        const std::vector<RvmMarker> ends = search(kEnd, false);
        markers.insert(markers.end(), begins.begin(), begins.end());
        markers.insert(markers.end(), ends.begin(), ends.end());
    }

    // TODO: translate each regions machine code into RVM bytecode
    // TODO: emit .rvm, extend the section table, and patch the marked call sites to enter the interpreter with the bytecode address.
    std::vector<RvmRegion> pair_regions(const std::vector<RvmMarker>& markers) {
        std::vector<RvmRegion> regions;
        std::size_t open = 0;
        bool in_region = false;
        for (const RvmMarker& marker : markers) {
            if (marker.begin && !in_region) {
                open = marker.offset;
                in_region = true;
            }
            else if (!marker.begin && in_region) {
                regions.push_back(RvmRegion{ open, marker.offset });
                in_region = false;
            }
        }
        return regions;
    }

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <image.exe|image.dll>\n", argv[0]);
        return 2;
    }
    std::vector<std::uint8_t> image;
    if (!read_file(argv[1], image)) {
        std::fprintf(stderr, "rvm_rewriter: cannot read %s\n", argv[1]);
        return 1;
    }
    if (image.size() < 2 || image[0] != 'M' || image[1] != 'Z') {
        std::fprintf(stderr, "rvm_rewriter: %s is not a PE image\n", argv[1]);
        return 1;
    }
    std::vector<RvmMarker> markers;
    find_markers(image, markers);
    const std::vector<RvmRegion> regions = pair_regions(markers);
    std::printf("rvm_rewriter: %zu marker(s), %zu paired region(s) in %s\n",
        markers.size(), regions.size(), argv[1]);
    for (const RvmRegion& region : regions)
        std::printf("  region 0x%zx..0x%zx (%zu bytes)\n", region.begin,
            region.end, region.end - region.begin);
    if (regions.empty()) {
        std::fprintf(stderr, "rvm_rewriter: no RvmBegin/RvmEnd regions, nothing to do\n");
        return 1;
    }
    return 0;
}
