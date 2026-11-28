/* Intentionally unsafe static fixture. Analyze as text. Never compile or run it. */
#include <stdio.h>
#include <stdlib.h>

int run_report(const char *user_path)
{
    char command[256];
    snprintf(command, sizeof command, "report --input %s", user_path);
    return system(command);
}

void log_message(const char *user_text)
{
    printf(user_text);
    fprintf(stderr, user_text);
}

FILE *open_listing(const char *directory)
{
    return popen(directory, "r");
}
