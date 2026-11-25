#include "internal.hpp"

namespace rac::detail {
namespace {

thread_local std::atomic<unsigned>* events = nullptr;

void count_foreground_event() {
    DWORD foreground_pid = 0;
    GetWindowThreadProcessId(GetForegroundWindow(), &foreground_pid);
    if (foreground_pid == GetCurrentProcessId()) events->fetch_add(1, std::memory_order_relaxed);
}

LRESULT CALLBACK mouse_hook(int code, WPARAM message, LPARAM data) {
    if (code == HC_ACTION && injected_input(code, reinterpret_cast<const MSLLHOOKSTRUCT*>(data)->flags,
                                            LLMHF_INJECTED))
        count_foreground_event();
    return CallNextHookEx(nullptr, code, message, data);
}

LRESULT CALLBACK keyboard_hook(int code, WPARAM message, LPARAM data) {
    if (code == HC_ACTION && injected_input(code, reinterpret_cast<const KBDLLHOOKSTRUCT*>(data)->flags,
                                            LLKHF_INJECTED))
        count_foreground_event();
    return CallNextHookEx(nullptr, code, message, data);
}

}

bool injected_input(int code, DWORD flags, DWORD injected_mask) {
    return code == HC_ACTION && (flags & injected_mask) != 0;
}

void check_input(InputCounters& input, Report& report) {
    if (const auto count = input.injected.exchange(0); count)
        report.findings.push_back({"input.injected", Severity::info,
            std::to_wstring(count) + L" injected events with the host foreground"});
    if (const auto error = input.error.exchange(0); error)
        win_error(report, "input.status", L"Input monitoring incomplete", error);
}

void monitor_input(HANDLE stop, std::atomic<unsigned>& count, std::atomic<DWORD>& error, HANDLE ready) noexcept {
    struct ResetEvents {
        ~ResetEvents() noexcept { events = nullptr; }
    };
    const ResetEvents reset;
    events = &count;
    HMODULE owner{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(reinterpret_cast<std::uintptr_t>(&mouse_hook)), &owner)) {
        error.store(GetLastError());
        if (ready) SetEvent(ready);
        return;
    }
    using Hook = WinResource<std::remove_pointer_t<HHOOK>, UnhookWindowsHookEx>;
    const Hook mouse(SetWindowsHookExW(WH_MOUSE_LL, mouse_hook, owner, 0));
    if (!mouse) error.store(GetLastError());
    const Hook keyboard(SetWindowsHookExW(WH_KEYBOARD_LL, keyboard_hook, owner, 0));
    if (!keyboard) error.store(GetLastError());
    if (ready) SetEvent(ready);
    if (mouse || keyboard) {
        for (;;) {
            const auto wake = MsgWaitForMultipleObjects(1, &stop, FALSE, INFINITE, QS_ALLINPUT);
            if (wake != WAIT_OBJECT_0 + 1) {
                if (wake == WAIT_FAILED) error.store(GetLastError());
                break;
            }
            MSG message{};
            if (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
                if (message.message == WM_QUIT) break;
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
}

}
