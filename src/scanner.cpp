#include "internal.hpp"

#include <array>
#include <cwchar>

namespace rac::detail {

bool read(HANDLE process, std::uintptr_t address, std::span<std::byte> buffer) {
    SIZE_T copied = 0;
    return ReadProcessMemory(process, reinterpret_cast<const void*>(address), buffer.data(), buffer.size(), &copied)
        && copied == buffer.size();
}

std::wstring hex(std::uintptr_t number) {
    std::array<wchar_t, 32> buffer{};
    std::swprintf(buffer.data(), buffer.size(), L"0x%llX", static_cast<unsigned long long>(number));
    return buffer.data();
}

std::wstring process_path(HANDLE process) {
    std::wstring path(32768, L'\0');
    auto length = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process, 0, path.data(), &length)) return {};
    path.resize(length);
    return path;
}

std::wstring directory(std::wstring_view path) {
    const auto separator = path.find_last_of(L"\\/");
    return separator == path.npos ? L"" : std::wstring(path.substr(0, separator + 1));
}

std::wstring basename(std::wstring_view path) {
    const auto separator = path.find_last_of(L"\\/");
    return std::wstring(separator == path.npos ? path : path.substr(separator + 1));
}

bool same_path(std::wstring_view left, std::wstring_view right) {
    return left.size() == right.size() && (left.empty() ||
        CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                             right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL);
}

const Module* containing(const Modules& modules, std::uintptr_t address) {
    for (const auto& module : modules) {
        if (address >= module.base && address - module.base < module.size) return &module;
    }
    return nullptr;
}

void diagnostic(Report& report, const char* check, std::wstring message) {
    report.diagnostics.push_back({check, Severity::info, std::move(message)});
}

void win_error(Report& report, const char* check, std::wstring action, DWORD error) {
    diagnostic(report, check, std::move(action) + L" (Win32 " + std::to_wstring(error) + L")");
}

std::string json_string(std::wstring_view value) {
    const auto length = static_cast<int>(value.size());
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), length, nullptr, 0, nullptr, nullptr);
    std::string utf8(static_cast<std::size_t>(size), '\0');
    if (size) WideCharToMultiByte(CP_UTF8, 0, value.data(), length, utf8.data(), size, nullptr, nullptr);
    std::string output = "\"";
    for (const auto byte : utf8) {
        const auto c = static_cast<unsigned char>(byte);
        if (c == '"' || c == '\\') output += '\\';
        if (c < 0x20) {
            constexpr char digits[] = "0123456789abcdef";
            output += "\\u00";
            output += digits[c >> 4];
            output += digits[c & 0xf];
        } else {
            output += byte;
        }
    }
    return output + "\"";
}

}

namespace rac {

namespace {

using namespace detail;

struct ScanTarget {
    Handle process;
    std::wstring path;
    Modules modules;
};

std::optional<ScanTarget> open_target(DWORD pid, Report& report) {
    // VirtualQueryEx needs QUERY_INFORMATION, not limited-query access
    Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!process) {
        win_error(report, "scan.status", L"OpenProcess failed", GetLastError());
        return std::nullopt;
    }
    BOOL wow64 = FALSE;
    if (!IsWow64Process(process.get(), &wow64)) {
        win_error(report, "scan.status", L"IsWow64Process failed", GetLastError());
        return std::nullopt;
    }
    if (wow64) {
        diagnostic(report, "scan.status", L"32-bit targets are not supported");
        return std::nullopt;
    }
    auto path = process_path(process.get());
    if (path.empty()) {
        diagnostic(report, "scan.status", L"Process image path unavailable");
        return std::nullopt;
    }
    auto modules = list_modules(pid, report);
    if (!modules) return std::nullopt;
    return ScanTarget{std::move(process), std::move(path), std::move(*modules)};
}

struct CheckContext {
    const Target* target;
    std::wstring_view executable;
    std::wstring_view extra_code_image;
    TrustCache& trust;
    IntegrityOffsets& offsets;
    InputCounters* input;
};

class Check {
public:
    virtual ~Check() noexcept = default;
    virtual void run(const CheckContext& context, Report& report) const = 0;
};

class ProcessCheck final : public Check {
public:
    using Action = void (*)(const Target&, const CheckContext&, Report&);
    explicit ProcessCheck(Action action) noexcept : action_(action) {}

    void run(const CheckContext& context, Report& report) const override {
        if (context.target) action_(*context.target, context, report);
    }

private:
    Action action_;
};

class InputCheck final : public Check {
public:
    void run(const CheckContext& context, Report& report) const override {
        if (context.input) check_input(*context.input, report);
    }
};

}

struct Scanner::State {
    detail::TrustCache trust;
    detail::IntegrityOffsets offsets;
    const std::array<std::unique_ptr<Check>, 6> checks{
        std::make_unique<ProcessCheck>([](const Target& target, const CheckContext& ctx, Report& report) {
            check_modules(target, directory(ctx.executable), ctx.trust, report);
        }),
        std::make_unique<ProcessCheck>([](const Target& target, const CheckContext&, Report& report) {
            check_memory(target, report);
        }),
        std::make_unique<ProcessCheck>([](const Target& target, const CheckContext& ctx, Report& report) {
            check_integrity(target, ctx.executable, ctx.trust, ctx.offsets, ctx.extra_code_image, report);
        }),
        std::make_unique<ProcessCheck>([](const Target& target, const CheckContext&, Report& report) {
            check_threads(target, report);
        }),
        std::make_unique<ProcessCheck>([](const Target& target, const CheckContext& ctx, Report& report) {
            check_handles(target, ctx.trust, report);
        }),
        std::make_unique<InputCheck>()
    };
};

Scanner::Scanner() : state_(std::make_unique<State>()) {}
Scanner::~Scanner() noexcept = default;

Report Scanner::scan() {
    return scan(GetCurrentProcessId());
}

Report Scanner::scan(InputCounters& input) {
    return scan(GetCurrentProcessId(), {}, &input);
}

Report Scanner::scan(unsigned long pid, std::wstring_view extra_code_image) {
    return scan(pid, extra_code_image, nullptr);
}

Report Scanner::scan(unsigned long pid, std::wstring_view extra_code_image, InputCounters* input) {
    Report report;
    const auto process = open_target(pid, report);
    const auto target = process ? std::optional(Target{process->process.get(), pid, process->modules}) : std::nullopt;
    const CheckContext context{target ? &*target : nullptr, process ? std::wstring_view(process->path) : L"",
                               extra_code_image, state_->trust, state_->offsets, input};
    for (const auto& check : state_->checks) check->run(context, report);
    return report;
}

std::string json_line(const Finding& finding) {
    const char* severity = "info";
    if (finding.severity == Severity::medium) severity = "medium";
    if (finding.severity == Severity::high) severity = "high";
    return "{\"check\":\"" + std::string(finding.check) + "\",\"severity\":\"" + severity +
        "\",\"evidence\":" + detail::json_string(finding.evidence) + "}";
}

}
