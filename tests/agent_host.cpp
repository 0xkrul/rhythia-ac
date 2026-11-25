#include "internal.hpp"

#include <iostream>

int wmain(int argc, wchar_t** argv) {
    if (argc != 4) return 2;
    rac::detail::ModuleRef agent(LoadLibraryExW(argv[1], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                                                LOAD_LIBRARY_SEARCH_SYSTEM32));
    if (!agent) {
        std::cerr << "Could not load agent (Win32 " << GetLastError() << ")\n";
        return 1;
    }
    using Start = BOOL (WINAPI*)(const wchar_t*, BOOL, const wchar_t*, DWORD) noexcept;
    using Stop = void (WINAPI*)() noexcept;
    const auto start = rac::detail::dll_export<Start>(L"rac_agent.dll", "RacStart");
    const auto stop = rac::detail::dll_export<Stop>(L"rac_agent.dll", "RacStop");
    if (!start || !stop || !start(argv[3], FALSE, argv[2], 0)) {
        std::cerr << "Could not start agent\n";
        return 1;
    }
    std::string command;
    std::getline(std::cin, command);
    const auto begin = GetTickCount64();
    stop();
    const auto stop_ms = GetTickCount64() - begin;
    agent.reset();
    while (GetModuleHandleW(L"rac_agent.dll")) {
        if (GetTickCount64() - begin >= 5000) {
            std::cerr << "Agent DLL did not unload\n";
            return 1;
        }
        Sleep(10);
    }
    std::cout << "RacStop returned in " << stop_ms << " ms; agent DLL unloaded\n";
    return command == "stop" && stop_ms < 1000 ? 0 : 1;
}
