#include "telemetry.hpp"

#include <winhttp.h>

#include <algorithm>
#include <array>
#include <deque>
#include <ostream>

namespace rac::detail {
namespace {

constexpr std::string_view pending_session = "00000000000000000000000000000000";

using InternetHandle = WinResource<void, WinHttpCloseHandle>;

struct Endpoint {
    std::wstring host;
    INTERNET_PORT port = 0;
    bool tls = false;
};

std::optional<Endpoint> parse_url(const wchar_t* url) {
    if (!url) return {};
    const std::wstring_view value(url);
    if (value.empty() || value.size() > 2048 || value.find_first_of(L"?#@") != value.npos) return {};
    URL_COMPONENTSW parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = static_cast<DWORD>(-1);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(url, 0, 0, &parts) || !parts.dwHostNameLength || !parts.nPort) return {};
    const auto path = parts.dwUrlPathLength ? std::wstring_view(parts.lpszUrlPath, parts.dwUrlPathLength) : L"";
    if (!path.empty() && path != L"/") return {};
    const std::wstring_view host(parts.lpszHostName, parts.dwHostNameLength);
    const bool tls = parts.nScheme == INTERNET_SCHEME_HTTPS;
    const bool loopback = same_path(host, L"localhost") || host == L"127.0.0.1" ||
        host == L"::1" || host == L"[::1]";
    if (!tls && (parts.nScheme != INTERNET_SCHEME_HTTP || !loopback)) return {};
    return Endpoint{std::wstring(host), parts.nPort, tls};
}

struct Response {
    std::optional<DWORD> status;
    DWORD error = 0;
    std::string body;
};

Response request_error(DWORD error = GetLastError()) { return {std::nullopt, error, {}}; }

class Http {
public:
    explicit Http(const std::optional<Endpoint>& endpoint)
        : session_(!endpoint ? nullptr :
                   WinHttpOpen(L"rhythia-ac/1", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0)),
          connection_(session_ ? WinHttpConnect(session_.get(), endpoint->host.c_str(), endpoint->port, 0) : nullptr),
          tls_(endpoint && endpoint->tls) {
        ready_ = connection_ && WinHttpSetTimeouts(session_.get(), 1000, 1000, 1000, 1000);
    }

    bool ready() const { return ready_; }

    Response post(const wchar_t* path, std::string_view payload, std::string_view mac = {}, bool read_body = false) const {
        if (!ready_) return {};
        const InternetHandle request(WinHttpOpenRequest(connection_.get(), L"POST", path, nullptr, nullptr,
                                                        nullptr, tls_ ? WINHTTP_FLAG_SECURE : 0));
        if (!request) return request_error();
        DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        DWORD disabled = WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES;
        DWORD header_limit = 8192;
        if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects)) ||
            !WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)))
            return request_error();
        WinHttpSetOption(request.get(), WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, &header_limit, sizeof(header_limit));
        std::wstring headers = L"Content-Type: application/json\r\n";
        if (!mac.empty()) headers += L"X-RAC-MAC: " + std::wstring(mac.begin(), mac.end()) + L"\r\n";
        const auto size = static_cast<DWORD>(payload.size());
        if (!WinHttpSendRequest(request.get(), headers.c_str(), static_cast<DWORD>(headers.size()),
                                const_cast<char*>(payload.data()), size, size, 0) ||
            !WinHttpReceiveResponse(request.get(), nullptr)) return request_error();
        DWORD status{};
        DWORD bytes = sizeof(status);
        if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 nullptr, &status, &bytes, nullptr)) return request_error();
        Response response{status ? std::optional(status) : std::nullopt, ERROR_SUCCESS, {}};
        if (!read_body || status != 201u) return response;
        std::array<char, 160> buffer{};
        while (response.body.size() < buffer.size()) {
            DWORD received = 0;
            if (!WinHttpReadData(request.get(), buffer.data(),
                                 static_cast<DWORD>(buffer.size() - response.body.size()), &received)) return request_error();
            if (!received) return response;
            response.body.append(buffer.data(), received);
        }
        return request_error(ERROR_INSUFFICIENT_BUFFER);
    }

private:
    InternetHandle session_;
    InternetHandle connection_;
    bool tls_;
    bool ready_ = false;
};

std::string outcome(const Response& response) {
    if (response.status) return "HTTP " + std::to_string(*response.status);
    return "Win32 " + std::to_string(response.error);
}

constexpr std::optional<int> nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return std::nullopt;
}

struct SessionKey {
    std::string id;
    std::array<BYTE, 32> key{};

    ~SessionKey() noexcept { clear(); }

    void clear() noexcept {
        id.clear();
        SecureZeroMemory(key.data(), key.size());
    }

    bool read(std::string_view reply) {
        constexpr std::string_view prefix = "{\"session_id\":\"";
        constexpr std::string_view separator = "\",\"key\":\"";
        const auto offset = prefix.size() + 32 + separator.size();
        if (reply.size() != offset + 64 + 2 || !reply.starts_with(prefix) ||
            reply.substr(prefix.size() + 32, separator.size()) != separator || !reply.ends_with("\"}")) return false;
        const auto name = reply.substr(prefix.size(), 32);
        if (!std::ranges::all_of(name, [](char c) { return nibble(c).has_value(); })) return false;
        for (std::size_t i = 0; i < key.size(); ++i) {
            const auto high = nibble(reply[offset + i * 2]);
            const auto low = nibble(reply[offset + i * 2 + 1]);
            if (!high || !low) { clear(); return false; }
            key[i] = static_cast<BYTE>((*high << 4) | *low);
        }
        id = name;
        return true;
    }
};

}

struct Reporter::State {
    struct Pending {
        std::uint64_t sequence;
        std::string body;
    };

    Http http;
    DWORD interval;
    Facts facts;
    SessionKey session;
    std::uint64_t next_seq = 1;
    std::deque<Pending> pending;

    State(const wchar_t* url, DWORD ms, Facts collected) : http(parse_url(url)), interval(ms), facts(std::move(collected)) {}

    bool handshake(std::ostream& log) {
        auto response = http.post(L"/v1/session", "{\"interval_ms\":" + std::to_string(interval) + "}", {}, true);
        const bool accepted = response.status == 201u && session.read(response.body);
        if (!response.body.empty()) SecureZeroMemory(response.body.data(), response.body.size());
        if (!accepted) log << "session handshake failed (" << outcome(response) << "); reports queued\n";
        return accepted;
    }
};

Reporter::Reporter(const wchar_t* url, DWORD interval_ms, Facts facts)
    : state_(std::make_unique<State>(url, interval_ms, std::move(facts))) {}

Reporter::~Reporter() noexcept = default;

bool Reporter::ready() const {
    return state_->http.ready() && state_->interval >= min_interval && state_->interval <= max_interval;
}

bool Reporter::submit(const Observation& sample, std::ostream& log) {
    if (!ready()) return false;
    auto& state = *state_;
    if (state.pending.size() == 8) {
        log << "report queue full; dropped seq " << state.pending.front().sequence << '\n';
        state.pending.pop_front();
    }
    const auto seq = state.next_seq++;
    state.facts.debugger = IsDebuggerPresent() != FALSE;
    state.pending.push_back({seq, serialize_report(pending_session, seq, state.facts, sample)});
    if (state.session.id.empty() && !state.handshake(log)) return false;
    bool accepted = false;
    for (unsigned sent = 0; sent < 3 && !state.pending.empty(); ++sent) {
        auto& report = state.pending.front();
        report.body.replace(report_prefix.size(), pending_session.size(), state.session.id);
        const auto mac = report_mac(state.session.key, report.sequence, report.body);
        if (mac.empty()) {
            log << "couldn't sign seq " << report.sequence << "; report queued\n";
            break;
        }
        const auto response = state.http.post(L"/v1/report", report.body, mac);
        const auto status = response.status;
        if (!status || *status >= 500u || status == 408u || status == 429u) {
            log << "report seq " << report.sequence << " queued (" << outcome(response) << ")\n";
            break;
        }
        if (status == 404u || status == 410u) {
            log << "session no longer open; dropped " << state.pending.size() << " queued reports\n";
            state.session.clear();
            state.pending.clear();
            state.next_seq = 1;
            break;
        }
        if (status != 201u) log << "dropped seq " << report.sequence << " (HTTP " << *status << ")\n";
        if (report.sequence == seq) accepted = status == 201u;
        state.pending.pop_front();
    }
    return accepted;
}

}
