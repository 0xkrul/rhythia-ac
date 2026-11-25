#include "internal.hpp"

#include <tlhelp32.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <set>

namespace rac::detail {
namespace {

struct HandleEntry {
    std::uintptr_t object;
    std::uintptr_t pid;
    std::uintptr_t value;
    ULONG access;
    USHORT trace;
    USHORT type;
    ULONG attributes;
    ULONG reserved;
};

constexpr auto header_size = 2 * sizeof(std::uintptr_t);
static_assert(sizeof(HandleEntry) == 40);

bool microsoft_system_image(const std::wstring& path, TrustCache& trust) {
    std::array<wchar_t, MAX_PATH> system{};
    const auto length = GetSystemDirectoryW(system.data(), MAX_PATH);
    if (!length || length >= system.size() || !same_path(directory(path), std::wstring(system.data()) + L"\\"))
        return false;
    const auto& signer = signature(path, trust);
    return signer.trusted && (same_path(signer.publisher, L"Microsoft Windows") ||
                              same_path(signer.publisher, L"Microsoft Corporation") ||
                              same_path(signer.publisher, L"Microsoft Windows Publisher"));
}

bool expected_denied_owner(std::wstring_view name, DWORD path_error) {
    return path_error == ERROR_ACCESS_DENIED && (same_path(name, L"csrss.exe") ||
        same_path(name, L"lsass.exe") || same_path(name, L"svchost.exe"));
}

std::map<DWORD, std::wstring> process_names() {
    std::map<DWORD, std::wstring> names;
    const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W process{};
    process.dwSize = sizeof(process);
    if (snapshot && Process32FirstW(snapshot.get(), &process)) {
        do {
            names.emplace(process.th32ProcessID, process.szExeFile);
        } while (Process32NextW(snapshot.get(), &process));
    }
    return names;
}

}

bool dangerous_access(ULONG access) {
    return (access & (PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)) != 0;
}

void check_handles(const Target& target, TrustCache& trust, Report& report) {
    using QuerySystem = LONG (NTAPI*)(ULONG, void*, ULONG, ULONG*);
    const auto query = ntdll_export<QuerySystem>("NtQuerySystemInformation");
    if (!query) {
        diagnostic(report, "handle.status", L"System handle query unavailable");
        return;
    }
    constexpr ULONG extended_handles = 64;
    constexpr auto length_mismatch = static_cast<LONG>(0xc0000004u);
    constexpr ULONG max_table = 64 * 1024 * 1024;
    ULONG capacity = 512 * 1024;
    ULONG used = 0;
    std::vector<BYTE> buffer;
    for (;;) {
        buffer.resize(capacity);
        const auto status = query(extended_handles, buffer.data(), capacity, &used);
        if (status >= 0) break;
        if (status != length_mismatch || capacity > max_table / 2 || used > max_table) {
            diagnostic(report, "handle.status", L"System handle query failed (NTSTATUS " +
                       hex(static_cast<ULONG>(status)) + L")");
            return;
        }
        capacity = (std::max)(capacity * 2, used);
    }
    std::uintptr_t count{};
    std::memcpy(&count, buffer.data(), sizeof(count));
    if (used < header_size || used > buffer.size() || count > (used - header_size) / sizeof(HandleEntry)) {
        diagnostic(report, "handle.status", L"System handle table format unavailable");
        return;
    }
    const auto entry_at = [&](std::size_t index) {
        HandleEntry entry{};
        std::memcpy(&entry, buffer.data() + header_size + index * sizeof(entry), sizeof(entry));
        return entry;
    };
    const auto self = GetCurrentProcessId();
    const auto value = reinterpret_cast<std::uintptr_t>(target.process);
    std::optional<HandleEntry> reference;
    for (std::size_t i = 0; i < count; ++i) {
        const auto entry = entry_at(i);
        if (entry.pid == self && entry.value == value) { reference = entry; break; }
    }
    if (!reference || !reference->object) {
        diagnostic(report, "handle.status", L"Kernel object identity unavailable; handle check skipped");
        return;
    }
    std::set<std::pair<DWORD, ULONG>> reported;
    std::optional<std::map<DWORD, std::wstring>> names;
    for (std::size_t i = 0; i < count; ++i) {
        const auto entry = entry_at(i);
        if (entry.object != reference->object || entry.type != reference->type ||
            entry.pid == target.pid || entry.pid > MAXDWORD || !dangerous_access(entry.access)) continue;
        const auto owner_pid = static_cast<DWORD>(entry.pid);
        if (owner_pid == 0 || owner_pid == 4) continue;
        if (!reported.emplace(owner_pid, entry.access).second) continue;
        const Handle owner(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, owner_pid));
        const auto path = owner ? process_path(owner.get()) : L"";
        const auto path_error = path.empty() ? GetLastError() : ERROR_SUCCESS;
        std::wstring identity = path;
        auto severity = Severity::high;
        if (path.empty()) {
            if (!names) names.emplace(process_names());
            const auto name = names->find(owner_pid);
            identity = L"path unavailable";
            if (name != names->end()) {
                identity = name->second + L"; " + identity;
                if (expected_denied_owner(name->second, path_error)) {
                    identity += L"; expected Windows image name, not verified";
                    severity = Severity::info;
                }
            }
        } else if (microsoft_system_image(path, trust)) {
            identity += L"; Microsoft-signed System32 image";
            severity = Severity::info;
        }
        report.findings.push_back({"handle.write_capable", severity,
            L"PID " + std::to_wstring(owner_pid) + L" (" + identity + L") granted access " + hex(entry.access)});
    }
}

}
