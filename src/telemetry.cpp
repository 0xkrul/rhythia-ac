#include "telemetry.hpp"

#include <bcrypt.h>

#include <algorithm>
#include <array>

namespace rac::detail {
namespace {

constexpr std::size_t max_wire_body = 60000;

class Sha256 {
public:
    explicit Sha256(std::span<const BYTE> key = {}) {
        BCRYPT_ALG_HANDLE algorithm{};
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
                                       key.empty() ? 0 : BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) return;
        algorithm_.reset(algorithm);
        DWORD length = 0;
        DWORD received = 0;
        if (BCryptGetProperty(algorithm_.get(), BCRYPT_OBJECT_LENGTH, reinterpret_cast<BYTE*>(&length),
                              sizeof(length), &received, 0) < 0 || !length) return;
        object_.resize(length);
        BCRYPT_HASH_HANDLE hash{};
        if (BCryptCreateHash(algorithm_.get(), &hash, object_.data(), length, const_cast<BYTE*>(key.data()),
                             static_cast<ULONG>(key.size()), 0) >= 0) hash_.reset(hash);
    }
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool add(std::span<const std::byte> bytes) const noexcept {
        return hash_ && BCryptHashData(hash_.get(), reinterpret_cast<BYTE*>(const_cast<std::byte*>(bytes.data())),
                                       static_cast<ULONG>(bytes.size()), 0) >= 0;
    }

    std::string finish() {
        std::array<BYTE, 32> digest{};
        if (!hash_ || BCryptFinishHash(hash_.get(), digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) return {};
        constexpr char digits[] = "0123456789abcdef";
        std::string out;
        for (const auto byte : digest) {
            out += digits[byte >> 4];
            out += digits[byte & 0xf];
        }
        return out;
    }

private:
    static void close_algorithm(BCRYPT_ALG_HANDLE value) noexcept { BCryptCloseAlgorithmProvider(value, 0); }
    WinResource<void, close_algorithm> algorithm_;
    std::vector<BYTE> object_;
    WinResource<void, BCryptDestroyHash> hash_;
};

std::string file_hash(const std::wstring& path) {
    const Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) return {};
    Sha256 hash;
    std::array<BYTE, 32 * 1024> bytes{};
    DWORD length = 0;
    while (ReadFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &length, nullptr)) {
        if (!length) return hash.finish();
        if (!hash.add(std::as_bytes(std::span(bytes).first(length)))) break;
    }
    return {};
}

std::string file_version(const std::wstring& path) {
    const auto bytes = GetFileVersionInfoSizeW(path.c_str(), nullptr);
    if (!bytes || bytes > 1024 * 1024) return {};
    std::vector<BYTE> buffer(bytes);
    if (!GetFileVersionInfoW(path.c_str(), 0, bytes, buffer.data())) return {};
    void* value = nullptr;
    UINT length = 0;
    if (!VerQueryValueW(buffer.data(), L"\\", &value, &length) || length < sizeof(VS_FIXEDFILEINFO)) return {};
    const auto& version = *static_cast<const VS_FIXEDFILEINFO*>(value);
    return std::to_string(HIWORD(version.dwFileVersionMS)) + "." + std::to_string(LOWORD(version.dwFileVersionMS)) +
        "." + std::to_string(HIWORD(version.dwFileVersionLS)) + "." + std::to_string(LOWORD(version.dwFileVersionLS));
}

bool elevated() {
    HANDLE raw{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
    const Handle token(raw);
    TOKEN_ELEVATION value{};
    DWORD length = 0;
    return GetTokenInformation(token.get(), TokenElevation, &value, sizeof(value), &length) && value.TokenIsElevated;
}

std::uint64_t client_ms() {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    const auto ticks = (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    constexpr std::uint64_t unix_epoch = 116444736000000000ULL;
    return ticks < unix_epoch ? 0 : (ticks - unix_epoch) / 10000;
}

const char* boolean(bool value) { return value ? "true" : "false"; }

}

Stopwatch::Stopwatch() {
    QueryPerformanceFrequency(&frequency_);
    QueryPerformanceCounter(&start_);
}

std::uint64_t Stopwatch::elapsed_ms() const {
    LARGE_INTEGER current{};
    if (frequency_.QuadPart <= 0 || !QueryPerformanceCounter(&current) || current.QuadPart < start_.QuadPart) return 0;
    const auto ticks = static_cast<std::uint64_t>(current.QuadPart - start_.QuadPart);
    const auto rate = static_cast<std::uint64_t>(frequency_.QuadPart);
    return (ticks / rate) * 1000 + (ticks % rate) * 1000 / rate;
}

Facts collect_facts() {
    Facts facts;
    facts.image = process_path(GetCurrentProcess());
    if (!facts.image.empty()) {
        facts.sha256 = file_hash(facts.image);
        facts.version = file_version(facts.image);
    }
    OSVERSIONINFOW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    const auto query = ntdll_export<LONG (WINAPI*)(OSVERSIONINFOW*)>("RtlGetVersion");
    if (query && query(&version) >= 0) facts.os_build = version.dwBuildNumber;
    facts.debugger = IsDebuggerPresent() != FALSE;
    facts.elevated = elevated();
    return facts;
}

Observation observe(Scanner& scanner, const Stopwatch& session_clock, InputCounters* input) {
    const Stopwatch scan_clock;
    auto report = input ? scanner.scan(*input) : scanner.scan();
    return {client_ms(), session_clock.elapsed_ms(), scan_clock.elapsed_ms(), std::move(report), false};
}

Observation end_observation(const Stopwatch& session_clock) {
    return {client_ms(), session_clock.elapsed_ms(), 0, {}, true};
}

std::string serialize_report(std::string_view session, std::uint64_t seq, const Facts& facts,
                             const Observation& sample) {
    std::string body = std::string(report_prefix) + std::string(session) +
        "\",\"seq\":" + std::to_string(seq) + ",\"client_ms\":" + std::to_string(sample.client_ms) +
        ",\"uptime_ms\":" + std::to_string(sample.uptime_ms) + ",\"scan_ms\":" + std::to_string(sample.scan_ms) +
        ",\"end\":" + boolean(sample.end) + ",\"facts\":{\"image\":" +
        json_string(std::wstring_view(facts.image).substr(0, 2048)) +
        ",\"sha256\":\"" + facts.sha256 + "\",\"version\":\"" + facts.version +
        "\",\"os_build\":" + std::to_string(facts.os_build) + ",\"debugger\":" + boolean(facts.debugger) +
        ",\"elevated\":" + boolean(facts.elevated) + "},\"findings\":[";
    bool first = true;
    std::size_t dropped = 0;
    for (const auto severity : {Severity::high, Severity::medium, Severity::info}) {
        for (const auto* group : {&sample.report.findings, &sample.report.diagnostics}) {
            for (const auto& finding : *group) {
                if (finding.severity != severity) continue;
                auto line = json_line({finding.check, severity, finding.evidence.substr(0, 1024)});
                if (body.size() + line.size() + 64 > max_wire_body) {
                    ++dropped;
                    continue;
                }
                if (!first) body += ',';
                first = false;
                body += line;
            }
        }
    }
    return body + "],\"omitted\":" + std::to_string(dropped) + "}";
}

std::string report_mac(std::span<const BYTE> key, std::uint64_t seq, std::string_view body) {
    if (key.size() != 32 || body.size() > max_wire_body) return {};
    const auto suffix = "\n" + std::to_string(seq);
    Sha256 hash(key);
    if (!hash.add(std::as_bytes(std::span(body))) || !hash.add(std::as_bytes(std::span(suffix)))) return {};
    return hash.finish();
}

}
