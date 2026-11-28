// Static fixture of safe or out-of-scope patterns. Analyze as text. Never compile or run it.
#include <cstdio>
#include <string>

struct Logger {
    void printf(const char *message);
};

template <typename T>
struct Runner {
    static int system(const char *command);
};

void show(Logger &logger, Logger *shared, const std::string &value)
{
    auto limit = 1'000'000;
    std::printf("%d %s\n", limit, value.c_str());
    logger.printf(value.c_str());
    shared->printf(value.c_str());
    Runner<int>::system(value.c_str());
    auto raw = R"text(system(value) and printf(value) are text here)text";
    std::printf(R"(%s)" "\n", raw);
}
