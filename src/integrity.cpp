#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <span>

namespace rac::detail {
namespace {

constexpr DWORD sample_size = 256 * 1024;

class DiskImage {
public:
    explicit DiskImage(const std::wstring& path)
        : file_(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)),
          mapping_(file_ ? CreateFileMappingW(file_.get(), nullptr, PAGE_READONLY, 0, 0, nullptr) : nullptr) {
        LARGE_INTEGER size{};
        if (!mapping_ || !GetFileSizeEx(file_.get(), &size) || size.QuadPart <= 0) return;
        size_ = static_cast<std::size_t>(size.QuadPart);
        view_.reset(static_cast<const BYTE*>(MapViewOfFile(mapping_.get(), FILE_MAP_READ, 0, 0, 0)));
    }

    bool parse() {
        const auto dos = object<IMAGE_DOS_HEADER>(raw(0, sizeof(IMAGE_DOS_HEADER)));
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
            return false;
        const auto offset = static_cast<std::size_t>(dos->e_lfanew);
        const auto headers = object<IMAGE_NT_HEADERS64>(raw(offset, sizeof(IMAGE_NT_HEADERS64)));
        if (!headers || headers->Signature != IMAGE_NT_SIGNATURE ||
            headers->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
            headers->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            headers->FileHeader.SizeOfOptionalHeader < sizeof(headers->OptionalHeader) ||
            headers->FileHeader.NumberOfSections > 96) return false;
        nt = *headers;
        auto section_offset = offset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
        for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i, section_offset += sizeof(IMAGE_SECTION_HEADER)) {
            const auto section = object<IMAGE_SECTION_HEADER>(raw(section_offset, sizeof(IMAGE_SECTION_HEADER)));
            if (!section) return false;
            sections.push_back(*section);
        }
        return true;
    }

    std::span<const BYTE> at(DWORD rva, std::size_t size) const {
        for (const auto& section : sections) {
            if (rva < section.VirtualAddress) continue;
            const auto offset = rva - section.VirtualAddress;
            if (offset <= section.SizeOfRawData && size <= section.SizeOfRawData - offset)
                return raw(static_cast<std::size_t>(section.PointerToRawData) + offset, size);
        }
        return {};
    }

    template<class T>
    static std::optional<T> object(std::span<const BYTE> bytes) {
        static_assert(std::is_trivially_copyable_v<T>);
        if (bytes.size() != sizeof(T)) return std::nullopt;
        T value{};
        std::memcpy(&value, bytes.data(), sizeof(T));
        return value;
    }

    template<class T>
    std::optional<T> get(DWORD rva) const {
        return object<T>(at(rva, sizeof(T)));
    }

    std::string name(DWORD rva) const {
        std::string result;
        for (unsigned i = 0; i < 256 && rva <= MAXDWORD - i; ++i) {
            const auto c = get<char>(rva + i);
            if (!c) break;
            if (!*c) return result;
            if (static_cast<unsigned char>(*c) >= 128) break;
            result.push_back(*c);
        }
        return {};
    }

    IMAGE_DATA_DIRECTORY directory(unsigned index) const {
        return index < nt.OptionalHeader.NumberOfRvaAndSizes ? nt.OptionalHeader.DataDirectory[index]
                                                            : IMAGE_DATA_DIRECTORY{};
    }

    IMAGE_NT_HEADERS64 nt{};
    std::vector<IMAGE_SECTION_HEADER> sections;

private:
    std::span<const BYTE> raw(std::size_t offset, std::size_t size) const {
        return view_ && offset <= size_ && size <= size_ - offset
            ? std::span<const BYTE>(view_.get() + offset, size) : std::span<const BYTE>{};
    }

    Handle file_;
    Handle mapping_;
    WinResource<const BYTE, UnmapViewOfFile> view_;
    std::size_t size_ = 0;
};

bool normalize(const DiskImage& disk, const Module& module, DWORD rva, std::span<BYTE> expected) {
    const auto delta = static_cast<std::uint64_t>(module.base) - disk.nt.OptionalHeader.ImageBase;
    const auto reloc = disk.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if (!delta || !reloc.Size) return true;
    if (reloc.Size > 8 * 1024 * 1024 || reloc.VirtualAddress > MAXDWORD - reloc.Size) return false;
    const auto bytes = disk.at(reloc.VirtualAddress, reloc.Size);
    if (bytes.empty()) return false;
    for (std::size_t pos = 0; pos < bytes.size();) {
        constexpr auto block_size = sizeof(IMAGE_BASE_RELOCATION);
        if (bytes.size() - pos < block_size) return false;
        const auto block = DiskImage::object<IMAGE_BASE_RELOCATION>(bytes.subspan(pos, block_size));
        if (!block || block->SizeOfBlock < block_size || block->SizeOfBlock > bytes.size() - pos) return false;
        const auto page = static_cast<std::uint64_t>(block->VirtualAddress);
        if (page + 4096 + sizeof(std::uint64_t) > rva && page < rva + expected.size()) {
            for (auto item = block_size; item + sizeof(WORD) <= block->SizeOfBlock; item += sizeof(WORD)) {
                WORD entry{};
                std::memcpy(&entry, bytes.data() + pos + item, sizeof(entry));
                if ((entry >> 12) == IMAGE_REL_BASED_ABSOLUTE) continue;
                const auto address = page + (entry & 0xfff);
                if (address + sizeof(std::uint64_t) <= rva || address >= rva + expected.size()) continue;
                if (address > MAXDWORD || (entry >> 12) != IMAGE_REL_BASED_DIR64) return false;
                const auto original = disk.get<std::uint64_t>(static_cast<DWORD>(address));
                if (!original) return false;
                const auto value = *original + delta;
                std::array<BYTE, sizeof(value)> adjusted{};
                std::memcpy(adjusted.data(), &value, sizeof(value));
                for (std::size_t k = 0; k < adjusted.size(); ++k) {
                    if (address + k >= rva && address + k - rva < expected.size())
                        expected[static_cast<std::size_t>(address + k - rva)] = adjusted[k];
                }
            }
        }
        pos += block->SizeOfBlock;
    }
    return true;
}

struct CodeBytes {
    std::vector<BYTE> live;
    std::vector<BYTE> expected;
};

std::optional<CodeBytes> code_bytes(const Target& target, const Module& module, const DiskImage& disk, DWORD rva,
                                    std::size_t size) {
    const auto bytes = disk.at(rva, size);
    if (bytes.empty() || rva >= module.size || size > module.size - rva) return std::nullopt;
    CodeBytes sample{std::vector<BYTE>(size), {bytes.begin(), bytes.end()}};
    if (!normalize(disk, module, rva, sample.expected) ||
        !read(target.process, module.base + rva, std::as_writable_bytes(std::span(sample.live)))) return std::nullopt;
    return sample;
}

std::optional<std::uintptr_t> detour(const Target& target, std::uintptr_t at, std::span<const BYTE> bytes) {
    if (bytes.size() >= 5 && bytes[0] == 0xe9) {
        std::int32_t delta{};
        std::memcpy(&delta, bytes.data() + 1, sizeof(delta));
        return at + 5 + static_cast<std::uintptr_t>(delta);
    }
    if (bytes.size() >= 2 && bytes[0] == 0xeb) {
        std::int8_t delta{};
        std::memcpy(&delta, bytes.data() + 1, sizeof(delta));
        return at + 2 + static_cast<std::uintptr_t>(delta);
    }
    if (bytes.size() >= 6 && bytes[0] == 0xff && bytes[1] == 0x25) {
        std::int32_t delta{};
        std::memcpy(&delta, bytes.data() + 2, sizeof(delta));
        if (const auto destination = read_object<std::uintptr_t>(target.process, at + 6 +
                                                                 static_cast<std::uintptr_t>(delta)))
            return destination;
    }
    if (bytes.size() >= 12 && bytes[0] == 0x48 && bytes[1] == 0xb8 && bytes[10] == 0xff && bytes[11] == 0xe0) {
        std::uintptr_t destination{};
        std::memcpy(&destination, bytes.data() + 2, sizeof(destination));
        return destination;
    }
    return std::nullopt;
}

const Module* image_owner(const Target& target, std::uintptr_t address) {
    const auto* owner = containing(target.modules, address);
    if (!owner) return nullptr;
    MEMORY_BASIC_INFORMATION page{};
    if (!VirtualQueryEx(target.process, reinterpret_cast<const void*>(address), &page, sizeof(page)) ||
        page.State != MEM_COMMIT || page.Type != MEM_IMAGE ||
        reinterpret_cast<std::uintptr_t>(page.AllocationBase) != owner->base) return nullptr;
    return owner;
}

void report_detour(const Target& target, TrustCache& trust, Report& report, const char* check,
                   std::wstring source, std::uintptr_t destination) {
    const auto* owner = image_owner(target, destination);
    const auto* signed_by = owner ? &signature(owner->path, trust) : nullptr;
    report.findings.push_back({check, hook_severity(signed_by), std::move(source) + L" -> " +
        hex(destination) + (owner ? L" (" + owner->path + L")" : L" (unbacked)")});
}

std::optional<DWORD> export_rva(const DiskImage& disk, const IMAGE_EXPORT_DIRECTORY& exports, std::string_view symbol) {
    if (exports.NumberOfNames > 65536 || exports.AddressOfNames > MAXDWORD - 65536 * sizeof(DWORD) ||
        exports.AddressOfNameOrdinals > MAXDWORD - 65536 * sizeof(WORD)) return std::nullopt;
    constexpr auto dword_size = static_cast<DWORD>(sizeof(DWORD));
    constexpr auto word_size = static_cast<DWORD>(sizeof(WORD));
    DWORD first = 0;
    DWORD end = exports.NumberOfNames;
    while (first < end) {
        const auto index = first + (end - first) / 2;
        const auto name = disk.get<DWORD>(exports.AddressOfNames + index * dword_size);
        if (!name) return std::nullopt;
        const auto value = disk.name(*name);
        if (value < symbol) first = index + 1;
        else if (value > symbol) end = index;
        else {
            const auto ordinal = disk.get<WORD>(exports.AddressOfNameOrdinals + index * word_size);
            if (!ordinal || *ordinal >= exports.NumberOfFunctions ||
                exports.AddressOfFunctions > MAXDWORD - *ordinal * dword_size) return std::nullopt;
            return disk.get<DWORD>(exports.AddressOfFunctions + *ordinal * dword_size);
        }
    }
    return std::nullopt;
}

using ExportNames = std::span<const std::string_view>;

constexpr std::string_view glfw_exports[] = {
    "glfwSwapBuffers", "glfwGetCursorPos", "glfwSetCursorPos", "glfwGetKey", "glfwGetMouseButton",
    "glfwPollEvents", "glfwGetTime", "glfwSetTime"
};
constexpr std::string_view gl_exports[] = {"wglSwapBuffers"};
constexpr std::string_view gdi_exports[] = {"SwapBuffers"};
constexpr std::string_view user_exports[] = {
    "GetCursorPos", "SetCursorPos", "GetAsyncKeyState", "GetKeyState", "GetRawInputData",
    "RegisterRawInputDevices", "SendInput"
};
constexpr std::string_view win32u_exports[] = {
    "NtUserGetCursorPos", "NtUserSetCursorPos", "NtUserGetAsyncKeyState", "NtUserGetKeyState",
    "NtUserGetRawInputData", "NtUserRegisterRawInputDevices", "NtUserSendInput"
};
constexpr std::string_view clock_exports[] = {"QueryPerformanceCounter", "QueryPerformanceFrequency"};
constexpr std::string_view nt_clock_exports[] = {
    "RtlQueryPerformanceCounter", "RtlQueryPerformanceFrequency", "NtQueryPerformanceCounter"
};

bool glfw_image(std::wstring_view name) {
    return same_path(name, L"glfw3.dll") || same_path(name, L"glfw.dll") || same_path(name, L"libglfw3.dll");
}

ExportNames game_exports(std::wstring_view name) {
    if (glfw_image(name)) return glfw_exports;
    if (same_path(name, L"opengl32.dll")) return gl_exports;
    if (same_path(name, L"gdi32.dll") || same_path(name, L"gdi32full.dll")) return gdi_exports;
    if (same_path(name, L"user32.dll")) return user_exports;
    if (same_path(name, L"win32u.dll")) return win32u_exports;
    if (same_path(name, L"kernel32.dll") || same_path(name, L"kernelbase.dll")) return clock_exports;
    if (same_path(name, L"ntdll.dll")) return nt_clock_exports;
    return {};
}

}

bool game_hook_symbol(std::string_view symbol) {
    for (const auto names : {ExportNames(glfw_exports), ExportNames(gl_exports), ExportNames(gdi_exports),
                              ExportNames(user_exports), ExportNames(win32u_exports), ExportNames(clock_exports),
                              ExportNames(nt_clock_exports)}) {
        if (std::find(names.begin(), names.end(), symbol) != names.end()) return true;
    }
    return false;
}

namespace {

void hot_exports(const Target& target, const Module& module, const DiskImage& disk, ExportNames names,
                 TrustCache& trust, Report& report) {
    const auto table = disk.directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!table.Size) return;
    const auto exports = disk.get<IMAGE_EXPORT_DIRECTORY>(table.VirtualAddress);
    if (!exports) return;
    for (auto name : names) {
        const auto rva = export_rva(disk, *exports, name);
        if (!rva || !*rva || (*rva >= table.VirtualAddress && *rva - table.VirtualAddress < table.Size)) continue;
        const auto bytes = code_bytes(target, module, disk, *rva, 16);
        if (!bytes || bytes->live == bytes->expected) continue;
        auto evidence = basename(module.path) + L"!" + std::wstring(name.begin(), name.end()) +
            L" at " + hex(module.base + *rva);
        if (const auto destination = detour(target, module.base + *rva, bytes->live))
            report_detour(target, trust, report, "code.export_detour", std::move(evidence), *destination);
        else
            report.findings.push_back({"code.export_changed", Severity::medium, std::move(evidence)});
    }
}

void text_sample(const Target& target, const Module& module, const DiskImage& disk, TrustCache& trust,
                 DWORD& offset, Report& report) {
    for (const auto& section : disk.sections) {
        if (std::memcmp(section.Name, ".text\0\0\0", sizeof(section.Name)) != 0) continue;
        const auto length = (std::min)(section.SizeOfRawData, section.Misc.VirtualSize);
        if (offset >= length) offset = 0;
        if (!length || section.VirtualAddress > MAXDWORD - length) return;
        const auto rva = section.VirtualAddress + offset;
        const auto count = (std::min)(sample_size, length - offset);
        offset += count;
        const auto bytes = code_bytes(target, module, disk, rva, count);
        if (!bytes) {
            diagnostic(report, "code.status", L"Cannot compare .text in " + module.path);
            return;
        }
        const auto& [live, expected] = *bytes;
        unsigned emitted = 0;
        for (std::size_t start = 0; start < count && emitted < 8;) {
            if (live[start] == expected[start]) { ++start; continue; }
            auto end = start + 1;
            while (end < count && live[end] != expected[end]) ++end;
            const auto address = module.base + rva + start;
            auto evidence = basename(module.path) + L" RVA " + hex(rva + start) + L".." + hex(rva + end - 1);
            const auto destination = detour(target, address, std::span(live).subspan(start));
            if (destination) {
                report_detour(target, trust, report, "code.text_detour", std::move(evidence), *destination);
                start = (std::max)(end, start + 12);
            } else {
                report.findings.push_back({"code.text_changed", Severity::medium, std::move(evidence)});
                start = end;
            }
            ++emitted;
        }
        return;
    }
}

bool system_import(const Modules& modules, std::wstring_view expected, std::wstring_view system_dir) {
    for (const std::wstring_view prefix : {L"api-ms-", L"ext-ms-"})
        if (same_path(expected.substr(0, prefix.size()), prefix)) return true;
    return std::any_of(modules.begin(), modules.end(), [&](const auto& module) {
        return same_path(basename(module.path), expected) && same_path(directory(module.path), system_dir);
    });
}

void imports(const Target& target, const Module& module, const DiskImage& disk, bool all_slots,
             TrustCache& trust, Report& report) {
    const auto table = disk.directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (!table.Size || table.VirtualAddress > MAXDWORD - table.Size) return;
    std::array<wchar_t, MAX_PATH> system{};
    const auto length = GetSystemDirectoryW(system.data(), MAX_PATH);
    const auto system_dir = length && length < system.size() ? std::wstring(system.data()) + L"\\" : L"";
    unsigned slots = 0;
    for (DWORD pos = 0; pos + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= table.Size &&
         pos < 256 * sizeof(IMAGE_IMPORT_DESCRIPTOR); pos += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto entry = disk.get<IMAGE_IMPORT_DESCRIPTOR>(table.VirtualAddress + pos);
        if (!entry || !entry->Name) break;
        const auto name = disk.name(entry->Name);
        const std::wstring expected(name.begin(), name.end());
        if (expected.empty() || !entry->FirstThunk) continue;
        const bool can_forward = all_slots || system_import(target.modules, expected, system_dir);
        const auto thunk = entry->OriginalFirstThunk ? entry->OriginalFirstThunk : entry->FirstThunk;
        for (DWORD offset = 0; slots < 4096 && offset <= MAXDWORD - thunk &&
             offset <= MAXDWORD - entry->FirstThunk; offset += sizeof(std::uint64_t), ++slots) {
            const auto key = disk.get<std::uint64_t>(thunk + offset);
            const auto rva = entry->FirstThunk + offset;
            if (!key || !*key || rva >= module.size ||
                module.size - rva < sizeof(std::uintptr_t)) break;
            if (!all_slots && (*key > MAXDWORD - sizeof(WORD) ||
                !game_hook_symbol(disk.name(static_cast<DWORD>(*key) + sizeof(WORD))))) continue;
            const auto destination = read_object<std::uintptr_t>(target.process, module.base + rva);
            if (!destination || !*destination) continue;
            const auto* owner = image_owner(target, *destination);
            if (owner && same_path(basename(owner->path), expected)) continue;
            // API sets and forwarded exports can end up in a different system DLL
            if (owner && can_forward && !system_dir.empty() &&
                same_path(directory(owner->path), system_dir)) continue;
            report_detour(target, trust, report, "code.iat_redirect", basename(module.path) + L" IAT " +
                hex(rva) + L" expected " + expected, *destination);
        }
    }
}

}

void check_integrity(const Target& target, std::wstring_view executable, TrustCache& trust, IntegrityOffsets& offsets,
                     std::wstring_view extra_code_image, Report& report) {
    for (const auto& module : target.modules) {
        const auto name = basename(module.path);
        const bool explicit_image = !extra_code_image.empty() && same_path(module.path, extra_code_image);
        const bool sample_text = explicit_image || same_path(module.path, executable);
        const bool scan_imports = sample_text || glfw_image(name);
        const auto exports = game_exports(name);
        if (!sample_text && !scan_imports && exports.empty()) continue;
        DiskImage disk(module.path);
        if (!disk.parse()) {
            diagnostic(report, "code.status", L"Cannot parse " + module.path);
            continue;
        }
        if (sample_text) text_sample(target, module, disk, trust, offsets[module.path], report);
        if (!exports.empty()) hot_exports(target, module, disk, exports, trust, report);
        if (scan_imports) imports(target, module, disk, explicit_image, trust, report);
    }
}

}
