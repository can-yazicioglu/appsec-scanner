// Static fixture of safe or out-of-scope patterns. Analyze as text. Never compile or run it.
#include <cstdio>
#include <cstring>
#include <string>

struct Logger {
    void printf(const char *message);
    char *gets(char *line);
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

void tag(Logger &logger, char *line, const std::string &value)
{
    char code[8];
    std::strcpy(code, "ok");
    logger.gets(line);
    std::sprintf(code, "%.7s", value.c_str());
    std::sscanf(value.c_str(), "%7[a-z]", code);
}
