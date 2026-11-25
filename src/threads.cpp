#include "internal.hpp"

#include <tlhelp32.h>

namespace rac::detail {

void report_thread_start(const Target& target, DWORD tid, std::uintptr_t start, Report& report) {
    if (!start) return;
    MEMORY_BASIC_INFORMATION page{};
    if (!VirtualQueryEx(target.process, reinterpret_cast<const void*>(start), &page, sizeof(page)) ||
        page.State != MEM_COMMIT) return;
    const auto* module = containing(target.modules, start);
    if (module && page.Type == MEM_IMAGE &&
        reinterpret_cast<std::uintptr_t>(page.AllocationBase) == module->base) return;
    const auto evidence = L"TID " + std::to_wstring(tid) + L" starts at " + hex(start);
    if (page.Type == MEM_IMAGE) {
        report.findings.push_back({"thread.unlisted_image_start", Severity::info, evidence});
    } else {
        report.findings.push_back({"thread.unbacked_start", Severity::high, evidence});
    }
}

void check_threads(const Target& target, Report& report) {
    using QueryThread = LONG (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    const auto query = ntdll_export<QueryThread>("NtQueryInformationThread");
    if (!query) {
        diagnostic(report, "thread.status", L"Thread start query unavailable");
        return;
    }
    const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snapshot) {
        win_error(report, "thread.status", L"Thread snapshot failed", GetLastError());
        return;
    }
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    if (!Thread32First(snapshot.get(), &entry)) {
        win_error(report, "thread.status", L"Thread iteration failed", GetLastError());
        return;
    }
    unsigned skipped = 0;
    unsigned queried = 0;
    do {
        if (entry.th32OwnerProcessID != target.pid) continue;
        const Handle thread(OpenThread(THREAD_QUERY_INFORMATION, FALSE, entry.th32ThreadID));
        std::uintptr_t start{};
        constexpr ULONG win32_start_address = 9;
        if (!thread || GetProcessIdOfThread(thread.get()) != target.pid ||
            query(thread.get(), win32_start_address, &start, sizeof(start), nullptr) < 0 || !start) {
            ++skipped;
            continue;
        }
        ++queried;
        report_thread_start(target, entry.th32ThreadID, start, report);
    } while (Thread32Next(snapshot.get(), &entry));
    if (skipped || !queried)
        diagnostic(report, "thread.status", L"Thread starts read: " + std::to_wstring(queried) +
                   L"; unavailable: " + std::to_wstring(skipped));
}

}
