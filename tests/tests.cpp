#include "child.hpp"
#include "telemetry.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <string_view>
#include <thread>

namespace {

using namespace rac;
using namespace rac::detail;

int failures;

void expect(bool condition, const char* description) {
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        ++failures;
    }
}

bool has(const Report& report, std::string_view check, std::wstring_view evidence = {},
         Severity minimum = Severity::info) {
    return std::any_of(report.findings.begin(), report.findings.end(), [&](const auto& finding) {
        return finding.check == check && finding.severity >= minimum &&
            finding.evidence.find(evidence) != std::wstring::npos;
    });
}

void print(const Report& report) {
    for (const auto* lines : {&report.findings, &report.diagnostics})
        for (const auto& line : *lines) std::cerr << json_line(line) << '\n';
}

bool wine() { return GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "wine_get_version") != nullptr; }

void game_policy() {
    constexpr std::wstring_view game = L"C:\\Games\\Rhythia\\";
    expect(bundled_module(L"c:\\games\\rhythia\\glfw3.dll", game) &&
           bundled_module(L"C:\\Games\\Rhythia\\runtimes\\win-x64\\native\\glfw3.dll", game),
           "modules shipped beside the game or in its native runtime directory are bundled");
    expect(!bundled_module(L"C:\\Games\\RhythiaOther\\glfw3.dll", game) &&
           !bundled_module(L"C:\\Games\\Rhythia\\fixture\\glfw3.dll", game),
           "game name prefix and arbitrary subdirectories do not establish trust");
    expect(game_hook_symbol("glfwSwapBuffers") && game_hook_symbol("wglSwapBuffers") &&
           game_hook_symbol("GetRawInputData") && game_hook_symbol("QueryPerformanceCounter") &&
           !game_hook_symbol("GetModuleHandleW"), "IAT scope covers game rendering, input and timing");
}

void input_check_dispatch() {
    Scanner scanner;
    InputCounters input;
    input.injected = 2;
    input.error = ERROR_ACCESS_DENIED;
    const auto report = scanner.scan(input);
    expect(has(report, "input.injected", L"2 injected events"), "scanner dispatches the input check");
    expect(std::ranges::any_of(report.diagnostics, [](const auto& item) {
        return item.check == std::string_view("input.status");
    }), "scanner records the input error as a diagnostic");
    expect(input.injected.load() == 0 && input.error.load() == 0, "scanner consumes the input counters");
}

void report_and_mac() {
    const Facts facts{L"game\\rhythia.exe", "aa", "1.2.3.4", 26100, false, true};
    Observation sample{100, 20, 3, {}, true};
    sample.report.findings.push_back({"test", Severity::high, L"quote\""});
    const auto body = serialize_report("test-session", 7, facts, sample);
    expect(body == "{\"schema\":1,\"session_id\":\"test-session\",\"seq\":7,\"client_ms\":100,"
                   "\"uptime_ms\":20,\"scan_ms\":3,\"end\":true,\"facts\":{\"image\":\"game\\\\rhythia.exe\","
                   "\"sha256\":\"aa\",\"version\":\"1.2.3.4\",\"os_build\":26100,\"debugger\":false,"
                   "\"elevated\":true},\"findings\":[{\"check\":\"test\",\"severity\":\"high\","
                   "\"evidence\":\"quote\\\"\"}],\"omitted\":0}", "report JSON has stable field order and escapes evidence");
    std::array<BYTE, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<BYTE>(i);
    const auto expected = "394e20475fbaec5739df184557fc11d52f64ca909be0f8104e77ba90753e8460";
    expect(report_mac(key, 7, "{}") == expected && report_mac(key, 7, "{}") == expected,
           "BCrypt MAC matches independent SHA-256 HMAC vector");
    expect(report_mac(key, 8, "{}") != expected && report_mac(key, 7, "{ }") != expected,
           "MAC covers both sequence and wire bytes");
}

int positive_host(const wchar_t* prefix, const wchar_t* path) {
    if (!same_path(basename(path), L"rac_fixture.dll")) return 1;
    const ModuleRef fixture(LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                                        LOAD_LIBRARY_SEARCH_SYSTEM32));
    if (!fixture) return 1;
    const auto entry = reinterpret_cast<std::uintptr_t>(GetProcAddress(fixture.get(), "FixtureVersion"));
    using ImportSlot = decltype(&GetKeyboardType)* (WINAPI*)();
    const auto helper = GetProcAddress(fixture.get(), "FixtureImportSlot");
    ImportSlot import_slot{};
    static_assert(sizeof(helper) == sizeof(import_slot));
    std::memcpy(&import_slot, &helper, sizeof(helper));
    if (!entry || !import_slot) return 1;

    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto granularity = static_cast<std::uintptr_t>(system.dwAllocationGranularity);
    const auto page_size = static_cast<std::size_t>(system.dwPageSize);
    const auto region = entry - entry % granularity;
    Pages allocation;
    for (auto candidate = region + granularity; !allocation && candidate - region < 32 * 1024 * 1024;
         candidate += granularity)
        allocation.reset(static_cast<BYTE*>(VirtualAlloc(reinterpret_cast<void*>(candidate), 2 * page_size,
                                                         MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)));
    auto* const probe = allocation.get();
    if (!probe) return 1;

    if (!read(GetCurrentProcess(), reinterpret_cast<std::uintptr_t>(fixture.get()),
              std::as_writable_bytes(std::span(probe, page_size)))) return 1;
    DWORD previous{};
    auto* const blank = probe + page_size;
    if (!VirtualProtect(blank, page_size, PAGE_EXECUTE_READ, &previous)) return 1;
    const auto suspended_start = reinterpret_cast<LPTHREAD_START_ROUTINE>(blank);
    // a suspended thread exposes its start address without running the blank page
    const Handle thread(CreateThread(nullptr, 0, suspended_start, nullptr, CREATE_SUSPENDED, nullptr));
    if (!thread) return 1;

    auto* const slot = import_slot();
    if (!VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &previous)) return 1;
    *slot = reinterpret_cast<decltype(&GetKeyboardType)>(probe);
    DWORD ignored{};
    if (!VirtualProtect(slot, sizeof(*slot), previous, &ignored)) return 1;
    std::array<BYTE, 5> branch{0xe9};
    const auto displacement = static_cast<std::int32_t>(reinterpret_cast<std::uintptr_t>(probe) - entry - branch.size());
    std::memcpy(branch.data() + 1, &displacement, sizeof(displacement));
    auto* const code = reinterpret_cast<void*>(entry);
    if (!VirtualProtect(code, branch.size(), PAGE_READWRITE, &previous)) return 1;
    std::memcpy(code, branch.data(), branch.size());
    if (!VirtualProtect(code, branch.size(), previous, &ignored) ||
        !FlushInstructionCache(GetCurrentProcess(), code, branch.size())) return 1;
    return ChildSignal(prefix, false).wait_for_parent(reinterpret_cast<std::uintptr_t>(probe));
}

void positive_child(const wchar_t* fixture_path) {
    Child child(L"--positive-child", fixture_path);
    const bool ready = child.ready();
    expect(ready, "positive child prepares its actual process artifacts");
    if (!ready) return;
    Report list_report;
    const auto modules = list_modules(child.pid(), list_report);
    if (!modules) {
        expect(false, "fixture appears in loader list");
        return;
    }
    const auto fixture = std::ranges::find_if(*modules, [](const auto& module) {
        return same_path(basename(module.path), L"rac_fixture.dll");
    });
    expect(fixture != modules->end(), "fixture appears in loader list");
    if (fixture == modules->end()) return;
    Scanner scanner;
    const auto report = scanner.scan(child.pid(), fixture->path);
    const auto header = hex(child.marker());
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto thread_entry = hex(child.marker() + system.dwPageSize);
    const auto private_exec = has(report, "memory.unbacked_exec", header);
    const auto private_pe = has(report, "memory.unlisted_pe", header, Severity::high);
    const auto destination = L" -> " + header + L" (unbacked)";
    const auto private_thread = has(report, "thread.unbacked_start", L"starts at " + thread_entry, Severity::high);
    const auto fixture_detour = [&](std::string_view check) {
        return std::any_of(report.findings.begin(), report.findings.end(), [&](const auto& event) {
            return check == event.check && event.severity == Severity::high &&
                event.evidence.starts_with(L"rac_fixture.dll ") && event.evidence.ends_with(destination);
        });
    };
    const auto patch = fixture_detour("code.text_detour");
    const auto iat = fixture_detour("code.iat_redirect");
    const auto untrusted = has(report, "module.untrusted", L"rac_fixture.dll");
    if (!private_exec || !private_pe || !private_thread || !patch || !iat || !untrusted) print(report);
    expect(private_exec, "child has an unbacked executable page");
    expect(private_pe, "child's private PE header plus executable page is high");
    expect(private_thread, "scanner queries the live suspended private thread start");
    expect(patch, "scanner finds the child's high-severity inline detour");
    expect(iat, "scanner finds the child's high-severity IAT redirect");
    expect(untrusted, "unsigned DLL outside the game directory is reported");
}

void clean_child_and_handles() {
    Child child(L"--clean-child");
    const bool ready = child.ready();
    expect(ready, "clean child becomes ready");
    if (!ready) return;
    Scanner scanner;
    const auto clean = scanner.scan(child.pid());
    if (!clean.findings.empty() || !clean.diagnostics.empty()) print(clean);
    expect(std::none_of(clean.findings.begin(), clean.findings.end(), [](const auto& event) {
        return event.severity == Severity::high;
    }), "clean child has zero high findings");
    expect(!has(clean, "handle.write_capable", {}, Severity::medium), "clean child has no elevated handle findings");
    expect(std::none_of(clean.diagnostics.begin(), clean.diagnostics.end(), [](const auto& event) {
        return !wine() || std::string_view(event.check) != "handle.status";
    }), "clean child completes supported scanner checks");
    if (wine()) {
        std::cout << "SKIP: live handle inventory requires native Windows\n";
        return;
    }
    if (failures) return;
    const auto owner = L"PID " + std::to_wstring(GetCurrentProcessId()) + L" (";
    expect(!has(clean, "handle.write_capable", owner), "parent has no write-capable handle before the test");
    const Handle write(OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, child.pid()));
    expect(static_cast<bool>(write), "acquire write and operation rights without modifying child");
    if (!write) return;
    const auto report = scanner.scan(child.pid());
    if (!has(report, "handle.write_capable", owner, Severity::high)) print(report);
    expect(has(report, "handle.write_capable", owner, Severity::high),
           "high-severity write-capable child handle identifies the parent");
}

bool interactive_desktop() {
    USEROBJECTFLAGS flags{};
    if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, &flags, sizeof(flags), nullptr) ||
        !(flags.dwFlags & WSF_VISIBLE)) return false;
    const WinResource<std::remove_pointer_t<HDESK>, CloseDesktop> desktop(OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS));
    if (!desktop) return false;
    std::array<wchar_t, MAX_PATH> input{}, current{};
    return GetUserObjectInformationW(desktop.get(), UOI_NAME, input.data(), sizeof(input), nullptr) &&
        GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, current.data(),
                                  sizeof(current), nullptr) && same_path(input.data(), current.data());
}

int input_child() {
    if (wine() || !interactive_desktop()) {
        std::cout << "SKIP: live input needs a native interactive Windows desktop\n";
        return 77;
    }
    const WinResource<std::remove_pointer_t<HWND>, DestroyWindow> window(CreateWindowExW(
        WS_EX_TOOLWINDOW, L"STATIC", L"Rhythia AC input self-test", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
        CW_USEDEFAULT, 320, 100, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr));
    if (!window) return 1;
    const Handle ready(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    const Handle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stop || !ready) return 1;
    std::atomic<unsigned> count{0};
    std::atomic<DWORD> error{0};
    std::thread hook([&] { monitor_input(stop.get(), count, error, ready.get()); });
    ShowWindow(window.get(), SW_SHOW);
    SetForegroundWindow(window.get());
    bool passed = false;
    if (WaitForSingleObject(ready.get(), 3000) == WAIT_OBJECT_0 && !error.load() &&
        GetForegroundWindow() == window.get()) {
        count.store(0);
        INPUT input{};
        input.type = INPUT_MOUSE;
        input.mi.dx = 1;
        input.mi.dwFlags = MOUSEEVENTF_MOVE;
        if (SendInput(1, &input, sizeof(input)) == 1) {
            const auto deadline = GetTickCount64() + 2000;
            while (!count.load() && GetTickCount64() < deadline) {
                MSG message{};
                while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
                Sleep(10);
            }
            passed = count.load() != 0;
        }
    }
    SetEvent(stop.get());
    hook.join();
    if (!passed)
        std::cerr << "FAIL: focused test window did not observe SendInput through low-level hook; hook error "
                  << error.load() << '\n';
    else
        std::cout << "Observed SendInput mouse event via monitor hook\n";
    return passed ? 0 : 1;
}

}

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && std::wstring_view(argv[1]) == L"--clean-child")
        return ChildSignal(argv[2], false).wait_for_parent();
    if (argc == 4 && std::wstring_view(argv[1]) == L"--positive-child")
        return positive_host(argv[2], argv[3]);
    if (argc == 3 && std::wstring_view(argv[1]) == L"--input-child") return input_child();
    if (argc == 2 && std::wstring_view(argv[1]) == L"--input") {
        Child child(L"--input-child");
        return static_cast<int>(child.exit_code().value_or(1));
    }
    if (argc != 2) return 2;
    expect(injected_input(HC_ACTION, LLMHF_INJECTED, LLMHF_INJECTED), "mouse injection flag");
    expect(injected_input(HC_ACTION, LLKHF_INJECTED, LLKHF_INJECTED), "keyboard injection flag");
    expect(!injected_input(-1, LLKHF_INJECTED, LLKHF_INJECTED) &&
           !injected_input(HC_ACTION, 0, LLKHF_INJECTED), "ignore unflagged and non-action input");
    expect(dangerous_access(PROCESS_VM_WRITE) && dangerous_access(PROCESS_VM_OPERATION) &&
           dangerous_access(PROCESS_CREATE_THREAD) && !dangerous_access(PROCESS_VM_READ), "handle access policy");
    const Signature overlay{true, L"Valve Corp."};
    const Signature imitation{false, L"Valve Corp."};
    const Signature other{true, L"Example Publisher"};
    expect(hook_severity(&overlay) == Severity::info && hook_severity(&other) == Severity::medium &&
           hook_severity(&imitation) == Severity::high && hook_severity(nullptr) == Severity::high,
           "trusted overlay downranks detours; an unverified name or unbacked target does not");
    expect(json_line({"test", Severity::info, L"quote\" slash\\ newline\n"}) ==
           "{\"check\":\"test\",\"severity\":\"info\",\"evidence\":\"quote\\\" slash\\\\ newline\\u000a\"}",
           "JSON Lines escaping");
    report_and_mac();
    game_policy();
    input_check_dispatch();
    clean_child_and_handles();
    positive_child(argv[1]);
    if (!failures) std::cout << "All self-test assertions passed\n";
    return failures ? 1 : 0;
}
