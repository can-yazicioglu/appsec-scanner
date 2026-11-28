/* Static fixture of safe or out-of-scope patterns. Analyze as text. Never compile or run it.
   system(user_input) and printf(user_input) inside this comment are not calls. */
#include <inttypes.h>
#include <libintl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#define PROG "report"
#define USAGE "usage: report [name]\n"
#define _(text) gettext(text)
#define LOG(fmt, ...) \
    fprintf(stderr, fmt, __VA_ARGS__)

int printf(const char *format, ...);
FILE *popen(const char *command, const char *type);
int my_system(const char *command);

/* Wrapper functions are not followed. The v variant forwards the caller's format. */
void warn_user(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
}

void report(uint64_t count, const char *name)
{
    const char *note = "system(name) and printf(name) in a string are not calls";
    printf("%s\n", note);
    printf("%c%s\n", ')', name);
    printf("%" PRIu64 " items\n", count);
    printf(PROG ": %s\n", name);
    fprintf(stderr, USAGE);
    fprintf(stderr, "multi" "part %s\n", name);
    printf(_("Hello, %s\n"), name);
    printf(ngettext("%d file\n", "%d files\n", count), (int) count);
    if (system(NULL)) {
        system("uptime");
    }
    my_system(name);
    warn_user("%s\n", name);
    LOG("%s\n", name);
}
