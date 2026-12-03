// Intentionally unsafe static fixture. Analyze as text. Never compile or run it.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace audit {
void record(const std::string &entry)
{
    std::printf(entry.c_str());
    std::system(("tar -czf fixture-archive.tgz " + entry).c_str());
}

void label(char *target, const std::string &entry)
{
    char name[64];
    std::strcpy(name, entry.c_str());
    std::sprintf(target, "%s: %s", name, entry.c_str());
    std::sscanf(entry.c_str(), "%*d %[^,]", name);
}
}
