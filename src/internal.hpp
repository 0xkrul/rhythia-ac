#pragma once

#include "rac/scanner.hpp"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace rac::detail {

static_assert(sizeof(void*) == 8);
#if !defined(_M_X64) && !defined(__x86_64__)
#error Rhythia AC requires Windows x64
#endif

class Handle {
public:
    explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() noexcept { if (*this) CloseHandle(value_); }
    Handle(Handle&& rhs) noexcept : value_(std::exchange(rhs.value_, nullptr)) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    explicit operator bool() const noexcept { return value_ && value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const noexcept { return value_; }

private:
    HANDLE value_;
};

template<auto Close>
struct WinDeleter {
    template<class T>
    void operator()(T* value) const noexcept { Close(value); }
};

template<class T, auto Close>
using WinResource = std::unique_ptr<T, WinDeleter<Close>>;

inline void release_pages(void* memory) noexcept { VirtualFree(memory, 0, MEM_RELEASE); }
using Pages = WinResource<BYTE, release_pages>;
using ModuleRef = WinResource<std::remove_pointer_t<HMODULE>, FreeLibrary>;

template<class Function>
Function dll_export(const wchar_t* module, const char* name) {
    const auto address = GetProcAddress(GetModuleHandleW(module), name);
    Function function = nullptr;
    static_assert(sizeof(address) == sizeof(function));
    std::memcpy(&function, &address, sizeof(function));
    return function;
}

template<class Function>
Function ntdll_export(const char* name) {
    return dll_export<Function>(L"ntdll.dll", name);
}

struct Module {
    std::uintptr_t base;
    std::size_t size;
    std::wstring path;
};

using Modules = std::vector<Module>;
struct Signature {
    bool trusted = false;
    std::wstring publisher;
};

using TrustCache = std::map<std::wstring, Signature>;
using IntegrityOffsets = std::map<std::wstring, DWORD>;

struct Target {
    HANDLE process;
    DWORD pid;
    const Modules& modules;
};

bool read(HANDLE process, std::uintptr_t address, std::span<std::byte> buffer);

template<class T>
std::optional<T> read_object(HANDLE process, std::uintptr_t address) {
    static_assert(std::is_trivially_copyable_v<T>);
    T value{};
    if (!read(process, address, std::as_writable_bytes(std::span(&value, 1)))) return std::nullopt;
    return value;
}

std::wstring hex(std::uintptr_t number);
std::string json_string(std::wstring_view value);
std::wstring process_path(HANDLE process);
std::wstring directory(std::wstring_view path);
std::wstring basename(std::wstring_view path);
bool same_path(std::wstring_view left, std::wstring_view right);
const Module* containing(const Modules& modules, std::uintptr_t address);
void diagnostic(Report& report, const char* check, std::wstring message);
void win_error(Report& report, const char* check, std::wstring action, DWORD error);

std::optional<Modules> list_modules(DWORD pid, Report& report);
bool bundled_module(std::wstring_view path, std::wstring_view game_dir);
void check_modules(const Target& target, std::wstring_view game_dir, TrustCache& cache, Report& report);
const Signature& signature(const std::wstring& path, TrustCache& cache);
bool overlay_publisher(const Signature& signature);
Severity hook_severity(const Signature* destination);
void check_memory(const Target& target, Report& report);
bool game_hook_symbol(std::string_view symbol);
void check_integrity(const Target& target, std::wstring_view executable, TrustCache& trust, IntegrityOffsets& offsets,
                     std::wstring_view extra_code_image, Report& report);
void check_threads(const Target& target, Report& report);
void report_thread_start(const Target& target, DWORD tid, std::uintptr_t start, Report& report);
void check_handles(const Target& target, TrustCache& trust, Report& report);
bool dangerous_access(ULONG access);
bool injected_input(int code, DWORD flags, DWORD injected_mask);
void check_input(InputCounters& input, Report& report);
void monitor_input(HANDLE stop, std::atomic<unsigned>& count, std::atomic<DWORD>& error,
                   HANDLE ready = nullptr) noexcept;

}
