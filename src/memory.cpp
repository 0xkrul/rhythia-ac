#include "internal.hpp"

#include <set>

namespace rac::detail {
namespace {

bool executable(DWORD protection) {
    switch (protection & 0xff) {
        case PAGE_EXECUTE: case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: return true;
        default: return false;
    }
}

bool pe_header(HANDLE process, std::uintptr_t base) {
    const auto dos = read_object<IMAGE_DOS_HEADER>(process, base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew < static_cast<LONG>(sizeof(*dos)) || dos->e_lfanew > 4096) return false;
    const auto nt = read_object<IMAGE_NT_HEADERS64>(process, base + static_cast<unsigned>(dos->e_lfanew));
    return nt && nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
        nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
        nt->FileHeader.NumberOfSections != 0 && nt->OptionalHeader.SizeOfImage >= 4096;
}

}

void check_memory(const Target& target, Report& report) {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto max = reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress);
    std::set<std::uintptr_t> checked_headers;
    std::set<std::uintptr_t> checked_executable;
    std::map<std::uintptr_t, DWORD> unlisted_headers;
    for (auto address = reinterpret_cast<std::uintptr_t>(system.lpMinimumApplicationAddress); address <= max;) {
        MEMORY_BASIC_INFORMATION region{};
        if (!VirtualQueryEx(target.process, reinterpret_cast<const void*>(address), &region, sizeof(region))) {
            const auto error = GetLastError();
            if (error != ERROR_INVALID_PARAMETER) win_error(report, "memory.status", L"Memory walk stopped", error);
            break;
        }
        const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
        const auto allocation = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
        const auto* module = containing(target.modules, base);
        const bool backed = region.Type == MEM_IMAGE && module && module->base == allocation;
        if (region.State == MEM_COMMIT && !backed) {
            if (checked_headers.insert(allocation).second && pe_header(target.process, allocation))
                unlisted_headers.emplace(allocation, region.Type);
            if (executable(region.Protect) && checked_executable.insert(allocation).second) {
                const auto kind = region.Type == MEM_PRIVATE ? L"private" :
                    (region.Type == MEM_IMAGE ? L"unlisted image" : L"mapped");
                report.findings.push_back({"memory.unbacked_exec", Severity::medium,
                    std::wstring(kind) + L" executable page at " + hex(base) + L" (allocation " + hex(allocation) + L")"});
            }
        }
        const auto next = base + region.RegionSize;
        if (next <= address) break;
        address = next;
    }
    for (const auto& [base, type] : unlisted_headers) {
        const auto severity = !checked_executable.contains(base) ? Severity::info :
            (type == MEM_IMAGE ? Severity::medium : Severity::high);
        report.findings.push_back({"memory.unlisted_pe", severity, L"PE header at " + hex(base)});
    }
}

}
