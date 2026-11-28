# Changelog

## Unreleased

- feat(sast): scan C and C++ sources (`.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx`, `.C`, `.H`) with a lexer that masks comments, string and character literals and raw strings, including ones that are never closed.
- feat(sast): add the `command-execution` rule for `system` and `popen` calls with a non-literal command, and the `format-string` rule for printf-family calls with a non-literal format. Both map to OWASP A03:2021 Injection and stay suspected.
- feat(cli): add the repeatable `source-scan --language` option. Directory scans read C and C++ only when it selects them, so default Python and JavaScript results are unchanged. A single C or C++ file, which earlier versions refused, is scanned by its extension.
- perf(sast): mask evidence literals in one pass. Files with many string literals no longer take quadratic time.
