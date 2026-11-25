#pragma once

#include "internal.hpp"

#include <iosfwd>
#include <span>

namespace rac::detail {

inline constexpr DWORD default_interval = 5000;
inline constexpr DWORD min_interval = 1000;
inline constexpr DWORD max_interval = 60000;
inline constexpr std::string_view report_prefix = "{\"schema\":1,\"session_id\":\"";

struct Facts {
    std::wstring image;
    std::string sha256;
    std::string version;
    DWORD os_build = 0;
    bool debugger = false;
    bool elevated = false;
};

struct Observation {
    std::uint64_t client_ms = 0;
    std::uint64_t uptime_ms = 0;
    std::uint64_t scan_ms = 0;
    Report report;
    bool end = false;
};

class Stopwatch {
public:
    Stopwatch();
    std::uint64_t elapsed_ms() const;

private:
    LARGE_INTEGER frequency_{};
    LARGE_INTEGER start_{};
};

Facts collect_facts();
Observation observe(Scanner& scanner, const Stopwatch& session_clock, InputCounters* input = nullptr);
Observation end_observation(const Stopwatch& session_clock);
std::string serialize_report(std::string_view session, std::uint64_t seq, const Facts& facts,
                             const Observation& sample);
std::string report_mac(std::span<const BYTE> key, std::uint64_t seq, std::string_view body);

class Reporter {
public:
    Reporter(const wchar_t* url, DWORD interval_ms, Facts facts);
    ~Reporter() noexcept;
    Reporter(const Reporter&) = delete;
    Reporter& operator=(const Reporter&) = delete;
    bool ready() const;
    bool submit(const Observation& sample, std::ostream& log);

private:
    struct State;
    std::unique_ptr<State> state_;
};

}
