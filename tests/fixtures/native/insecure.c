/* Intentionally unsafe static fixture. Analyze as text. Never compile or run it. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

void greet(char *greeting, const char *user_name)
{
    char name[32];
    strcpy(name, user_name);
    strcat(greeting, name);
    sprintf(greeting, "Hello, %s!", user_name);
}

void format_line(char *line, const char *format, va_list args)
{
    vsprintf(line, format, args);
}

int read_account(FILE *input, char *line)
{
    char account[16];
    gets(line);
    return fscanf(input, "%s", account);
}
