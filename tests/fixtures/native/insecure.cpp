// Intentionally unsafe static fixture. Analyze as text. Never compile or run it.
#include <cstdio>
#include <cstdlib>
#include <string>

namespace audit {
void record(const std::string &entry)
{
    std::printf(entry.c_str());
    std::system(("tar -czf fixture-archive.tgz " + entry).c_str());
}
}
