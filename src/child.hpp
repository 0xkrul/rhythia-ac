#pragma once

#include "internal.hpp"

#include <array>

namespace rac::detail {

class ChildSignal {
public:
    ChildSignal(const std::wstring& prefix, bool create)
        : ready(create ? CreateEventW(nullptr, TRUE, FALSE, (prefix + L"_ready").c_str())
                       : OpenEventW(EVENT_MODIFY_STATE, FALSE, (prefix + L"_ready").c_str())),
          stop(create ? CreateEventW(nullptr, TRUE, FALSE, (prefix + L"_stop").c_str())
                      : OpenEventW(SYNCHRONIZE, FALSE, (prefix + L"_stop").c_str())),
          shared_(create ? CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                             sizeof(std::uintptr_t), (prefix + L"_data").c_str())
                         : OpenFileMappingW(FILE_MAP_WRITE, FALSE, (prefix + L"_data").c_str())) {
        if (shared_) value_.reset(static_cast<std::uintptr_t*>(MapViewOfFile(shared_.get(), FILE_MAP_WRITE, 0, 0, 0)));
    }

    bool valid() const { return ready && stop && value_; }
    std::uintptr_t marker() const { return *value_; }
    int wait_for_parent(std::uintptr_t marker = 0) const {
        if (!valid()) return 1;
        *value_ = marker;
        if (!SetEvent(ready.get())) return 1;
        return WaitForSingleObject(stop.get(), 30000) == WAIT_OBJECT_0 ? 0 : 1;
    }

    Handle ready;
    Handle stop;
private:
    Handle shared_;
    WinResource<std::uintptr_t, UnmapViewOfFile> value_;
};

class Child {
public:
    Child(const wchar_t* mode, const wchar_t* argument = nullptr)
        : prefix_(L"Local\\rac_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                  std::to_wstring(GetTickCount64()) + L"_" + std::to_wstring(++sequence_)),
          signal_(prefix_, true), process_(launch(mode, argument)) {}

    ~Child() noexcept {
        if (signal_.stop) SetEvent(signal_.stop.get());
        if (process_) WaitForSingleObject(process_.get(), 5000);
    }

    bool ready() const {
        if (!process_) return false;
        const std::array events{process_.get(), signal_.ready.get()};
        return WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE, 10000) ==
            WAIT_OBJECT_0 + 1;
    }

    std::optional<DWORD> exit_code() const {
        if (!process_ || WaitForSingleObject(process_.get(), 10000) != WAIT_OBJECT_0) return std::nullopt;
        DWORD code{};
        if (!GetExitCodeProcess(process_.get(), &code)) return std::nullopt;
        return code;
    }

    DWORD pid() const { return pid_; }
    std::uintptr_t marker() const { return signal_.marker(); }

private:
    Handle launch(const wchar_t* mode, const wchar_t* argument) {
        if (!signal_.valid()) return Handle();
        const auto self = process_path(GetCurrentProcess());
        if (self.empty()) return Handle();
        std::wstring command = L"\"" + self + L"\" " + mode + L" " + prefix_;
        if (argument) {
            const std::wstring_view path(argument);
            if (path.empty() || path.back() == L'\\' || path.find(L'"') != path.npos) return Handle();
            command += L" \"" + std::wstring(argument) + L"\"";
        }
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION child{};
        if (!CreateProcessW(self.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                            nullptr, &startup, &child)) return Handle();
        pid_ = child.dwProcessId;
        const Handle creation(child.hProcess);
        const Handle thread(child.hThread);
        return Handle(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid_));
    }

    static inline std::atomic<unsigned> sequence_{0};
    std::wstring prefix_;
    ChildSignal signal_;
    DWORD pid_ = 0;
    Handle process_;
};

}
