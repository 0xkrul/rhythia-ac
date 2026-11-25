#include "child.hpp"
#include "telemetry.hpp"

#include <algorithm>
#include <iostream>
#include <limits>
#include <string_view>

namespace {

using namespace rac::detail;

class FileView {
public:
    explicit FileView(const wchar_t* path)
        : file_(CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr)) {
        LARGE_INTEGER length{};
        if (!file_ || !GetFileSizeEx(file_.get(), &length) || length.QuadPart <= 0) return;
        size_ = static_cast<std::size_t>(length.QuadPart);
        const Handle mapping(CreateFileMappingW(file_.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (mapping) view_.reset(MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 0));
    }
    std::uintptr_t address() const { return reinterpret_cast<std::uintptr_t>(view_.get()); }
    std::optional<std::size_t> header_size() const {
        IMAGE_DOS_HEADER dos{};
        if (!view_ || size_ < sizeof(dos)) return std::nullopt;
        std::memcpy(&dos, view_.get(), sizeof(dos));
        if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < static_cast<LONG>(sizeof(dos)) ||
            dos.e_lfanew > 4096) return std::nullopt;
        const auto offset = static_cast<std::size_t>(dos.e_lfanew);
        IMAGE_NT_HEADERS64 nt{};
        if (offset > size_ || sizeof(nt) > size_ - offset) return std::nullopt;
        std::memcpy(&nt, static_cast<const BYTE*>(view_.get()) + offset, sizeof(nt));
        const auto headers = static_cast<std::size_t>(nt.OptionalHeader.SizeOfHeaders);
        if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
            nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || headers < offset + sizeof(nt) ||
            headers > size_ || headers > 65536) return std::nullopt;
        return headers;
    }

private:
    Handle file_;
    WinResource<void, UnmapViewOfFile> view_;
    std::size_t size_ = 0;
};

int inspect_image(HANDLE process, DWORD pid, std::uintptr_t address, const wchar_t* path, bool private_demo) {
    rac::Report report;
    const auto evidence = L"PE header at " + hex(address);
    if (const auto modules = list_modules(pid, report)) check_memory({process, pid, *modules}, report);
    for (const auto& diagnostic : report.diagnostics) std::cerr << rac::json_line(diagnostic) << '\n';
    const auto result = std::find_if(report.findings.begin(), report.findings.end(), [&](const auto& event) {
        return std::string_view(event.check) == "memory.unlisted_pe" && event.evidence == evidence;
    });
    const auto expected = private_demo ? rac::Severity::high : rac::Severity::info;
    if (result == report.findings.end() || result->severity != expected) {
        std::cerr << "Unlisted x64 PE finding missing or unexpected severity\n";
        return 1;
    }
    if (private_demo) {
        const auto allocation = L" (allocation " + hex(address) + L")";
        const auto executable = std::find_if(report.findings.begin(), report.findings.end(), [&](const auto& event) {
            return std::string_view(event.check) == "memory.unbacked_exec" &&
                event.evidence.starts_with(L"private executable page") && event.evidence.ends_with(allocation);
        });
        if (executable == report.findings.end()) {
            std::cerr << "Private executable test page finding missing\n";
            return 1;
        }
        std::cout << rac::json_line(*executable) << '\n';
    }
    result->evidence += std::wstring(private_demo ? L" (private header + blank RX test page: " :
                                                    L" (read-only file view: ") + path + L")";
    std::cout << rac::json_line(*result) << '\n';
    return report.diagnostics.empty() ? 0 : 1;
}

int map_child(const wchar_t* prefix, const wchar_t* path) {
    FileView view(path);
    const auto headers = view.header_size();
    if (!headers) {
        std::cerr << "Cannot read x64 PE headers from demo file\n";
        return 1;
    }
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto page = static_cast<std::size_t>(system.dwPageSize);
    const auto data_size = (*headers + page - 1) / page * page;
    const Pages probe(static_cast<BYTE*>(VirtualAlloc(nullptr, data_size + page, MEM_RESERVE | MEM_COMMIT,
                                                      PAGE_READWRITE)));
    if (!probe) return 1;
    std::memcpy(probe.get(), reinterpret_cast<const void*>(view.address()), *headers);
    DWORD previous{};
    if (!VirtualProtect(probe.get(), data_size, PAGE_READONLY, &previous) ||
        !VirtualProtect(probe.get() + data_size, page, PAGE_EXECUTE_READ, &previous)) return 1;
    return ChildSignal(prefix, false).wait_for_parent(reinterpret_cast<std::uintptr_t>(probe.get()));
}

int map_demo(const wchar_t* path) {
    Child host(L"--private-pe-child", path);
    if (!host.ready()) {
        std::cerr << "Private PE demo host failed to start\n";
        return 1;
    }
    const Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, host.pid()));
    if (!process) {
        std::cerr << "Cannot open demo host for read-only scanning\n";
        return 1;
    }
    return inspect_image(process.get(), host.pid(), host.marker(), path, true);
}

}

int wmain(int argc, wchar_t** argv) {
    if (argc == 4 && std::wstring_view(argv[1]) == L"--private-pe-child") return map_child(argv[2], argv[3]);
    if (argc == 3 && std::wstring_view(argv[1]) == L"--map-demo") return map_demo(argv[2]);
    if (argc == 3 && std::wstring_view(argv[1]) == L"--report-once") {
        const Stopwatch clock;
        Reporter reporter(argv[2], default_interval, collect_facts());
        if (!reporter.ready()) {
            std::cerr << "Expected an HTTPS origin or a loopback HTTP origin\n";
            return 2;
        }
        rac::Scanner scanner;
        auto sample = observe(scanner, clock);
        sample.end = true;
        if (!reporter.submit(sample, std::cerr)) return 1;
        std::cout << "Verified report accepted\n";
        return 0;
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--inspect-image") {
        FileView view(argv[2]);
        if (!view.address()) {
            std::cerr << "Cannot map PE as non-executing data (Win32 " << GetLastError() << ")\n";
            return 1;
        }
        return inspect_image(GetCurrentProcess(), GetCurrentProcessId(), view.address(), argv[2], false);
    }
    if (argc != 3 || std::wstring_view(argv[1]) != L"--pid") {
        std::cerr << "Usage: rac_scan --pid <pid> | --inspect-image <dll> | --map-demo <dll> | --report-once <url>\n";
        return 2;
    }
    unsigned long pid = 0;
    for (wchar_t c : std::wstring_view(argv[2])) {
        if (c < L'0' || c > L'9' ||
            pid > (std::numeric_limits<unsigned long>::max() - static_cast<unsigned long>(c - L'0')) / 10) {
            std::cerr << "Invalid PID\n";
            return 2;
        }
        pid = pid * 10 + static_cast<unsigned long>(c - L'0');
    }
    if (!pid) {
        std::cerr << "Invalid PID\n";
        return 2;
    }
    rac::Scanner scanner;
    const auto report = scanner.scan(pid);
    for (const auto& finding : report.findings) std::cout << rac::json_line(finding) << '\n';
    for (const auto& diagnostic : report.diagnostics) std::cerr << rac::json_line(diagnostic) << '\n';
    return report.diagnostics.empty() ? 0 : 1;
}
