#include "telemetry.hpp"

#include <filesystem>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <thread>

namespace {

using namespace rac::detail;

struct Session {
    ModuleRef module;
    Handle stop{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::wstring log_path;
    std::wstring server_url;
    DWORD interval = default_interval;
    bool observe_input = false;
    rac::InputCounters input;
};

class SessionLock {
public:
    void lock() noexcept { AcquireSRWLockExclusive(&lock_); }
    void unlock() noexcept { ReleaseSRWLockExclusive(&lock_); }
    void lock_shared() noexcept { AcquireSRWLockShared(&lock_); }
    void unlock_shared() noexcept { ReleaseSRWLockShared(&lock_); }

private:
    SRWLOCK lock_ = SRWLOCK_INIT;
};

SessionLock session_lock;
Session* session = nullptr;

void collect(Session& instance, std::ostream& log) {
    const Stopwatch session_clock;
    Reporter reporter(instance.server_url.c_str(), instance.interval, collect_facts());
    if (!reporter.ready()) {
        log << "collector could not initialize the endpoint\n";
        return;
    }
    rac::Scanner scanner;
    bool sent = false;
    while (WaitForSingleObject(instance.stop.get(), 0) == WAIT_TIMEOUT) {
        const Stopwatch iteration;
        const auto sample = observe(scanner, session_clock, instance.observe_input ? &instance.input : nullptr);
        sent |= reporter.submit(sample, log);
        log.flush();
        const auto elapsed = iteration.elapsed_ms();
        const auto delay = elapsed < instance.interval ? instance.interval - static_cast<DWORD>(elapsed) : 0;
        if (WaitForSingleObject(instance.stop.get(), delay) != WAIT_TIMEOUT) break;
    }
    if (sent) reporter.submit(end_observation(session_clock), log);
}

void run(Session& instance) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    if (WaitForSingleObject(instance.stop.get(), 0) != WAIT_TIMEOUT) return;
    std::ofstream log;
    std::jthread input;
    try {
        log.open(std::filesystem::path(instance.log_path), std::ios::app);
        if (instance.observe_input) {
            input = std::jthread([&instance] {
                monitor_input(instance.stop.get(), instance.input.injected, instance.input.error);
            });
        }
        collect(instance, log);
    } catch (...) {
        log << "collector stopped after an internal error\n";
    }
    SetEvent(instance.stop.get());
}

DWORD WINAPI worker(void* context) noexcept {
    std::unique_ptr<Session> instance(static_cast<Session*>(context));
    auto module = std::move(instance->module);
    try {
        run(*instance);
    } catch (...) {
        OutputDebugStringW(L"rac: could not start the collector worker\n");
    }
    {
        const std::lock_guard lock(session_lock);
        session = nullptr;
    }
    instance.reset();
    FreeLibraryAndExitThread(module.release(), 0);
}

}

extern "C" __declspec(dllexport) BOOL WINAPI RacStart(const wchar_t* log_path, BOOL observe_input,
                                                     const wchar_t* server_url, DWORD interval_ms) noexcept {
    if (!log_path || !*log_path || !server_url || !*server_url) return FALSE;
    if (!interval_ms) interval_ms = default_interval;
    if (interval_ms < min_interval || interval_ms > max_interval) return FALSE;
    std::unique_ptr<Session> instance;
    try {
        instance = std::make_unique<Session>();
        instance->log_path = log_path;
        instance->server_url = server_url;
        instance->observe_input = observe_input != FALSE;
        instance->interval = interval_ms;
    } catch (...) {
        return FALSE;
    }
    if (!instance->stop) return FALSE;
    HMODULE module{};
    // keep the dll loaded until the worker exits; RacStop doesn't wait for the network
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           reinterpret_cast<LPCWSTR>(reinterpret_cast<std::uintptr_t>(&worker)), &module)) return FALSE;
    instance->module.reset(module);
    Session* active;
    {
        const std::lock_guard lock(session_lock);
        if (session) return FALSE;
        active = instance.release();
        session = active;
    }
    const Handle thread(CreateThread(nullptr, 0, worker, active, 0, nullptr));
    if (thread) return TRUE;
    {
        const std::lock_guard lock(session_lock);
        session = nullptr;
    }
    instance.reset(active);
    return FALSE;
}

extern "C" __declspec(dllexport) void WINAPI RacStop() noexcept {
    const std::shared_lock lock(session_lock);
    if (session) SetEvent(session->stop.get());
}
