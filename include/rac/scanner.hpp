#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace rac {

enum class Severity { info, medium, high };

struct Finding {
    const char* check;
    Severity severity;
    std::wstring evidence;
};

struct Report {
    std::vector<Finding> findings;
    std::vector<Finding> diagnostics;
};

struct InputCounters {
    std::atomic<unsigned> injected{0};
    std::atomic<unsigned long> error{0};
};

class Scanner {
public:
    Scanner();
    ~Scanner() noexcept;
    Scanner(const Scanner&) = delete;
    Scanner& operator=(const Scanner&) = delete;
    Report scan();
    Report scan(InputCounters& input);
    Report scan(unsigned long pid, std::wstring_view extra_code_image = {});

private:
    Report scan(unsigned long pid, std::wstring_view extra_code_image, InputCounters* input);
    struct State;
    std::unique_ptr<State> state_;
};

std::string json_line(const Finding& finding);

}
