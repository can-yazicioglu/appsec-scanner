# Changelog

## Unreleased

- feat(sast): scan C and C++ sources (`.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx`, `.C`, `.H`) with a lexer that masks comments, string and character literals and raw strings, including ones that are never closed.
- feat(sast): add the `command-execution` rule for `system` and `popen` calls with a non-literal command, and the `format-string` rule for printf-family calls with a non-literal format. Both map to OWASP A03:2021 Injection and stay suspected.
- feat(cli): add the repeatable `source-scan --language` option. Directory scans read C and C++ only when it selects them, so default Python and JavaScript results are unchanged. A single C or C++ file, which earlier versions refused, is scanned by its extension.
- perf(sast): mask evidence literals in one pass. Files with many string literals no longer take quadratic time.
- fix(sast): quote the reported line in Python and JavaScript evidence. A vertical tab, form feed or Unicode line separator such as U+2028, and in JavaScript a lone CR, moved the evidence to another line. In Python these characters also moved the literal and comment masks, so part of a quoted secret or SQL string could be stored and exported. A lone CR in Python could leave a comment unmasked, and inside a multiline string it could stop the scan with an IndexError while the scan was recorded as completed.
- fix(sast): read UTF-8 sources that start with a byte order mark. Python files with one failed to parse, which left the scan partial or failed. In C and C++ files a directive on the first line was read as code, so a macro body or a string macro could cause a false finding. JavaScript, C and C++ evidence for the first line kept the mark.
- fix(sast): record a source scan that stops on an unexpected error as `partial` or `failed`, as DAST scans already are, and keep only the error type because the message can quote source text. Before, the error escaped after the scan was stored with the status it had reached, often `completed`, and the CLI exited 1.
