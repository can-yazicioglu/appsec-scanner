"""Local pattern review only: parse text/AST, never import or execute source."""

import ast
import bisect
import io
import os
import re
import stat
import tokenize
import unicodedata
from contextlib import closing
from pathlib import Path

from .errors import InputError, within
from .models import display_path, finding, location
from .walk import FILE, Entry, read_at_most, walk

SQL_WORD = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b", re.I)
SECRET_NAME = re.compile(
    r"(?:password|passwd|secret|secret_key|api_?key|access_?token|auth_?token|token)$", re.I
)
# JavaScript lexing, see javascript_spans: runs of code, comments, and single characters
# that open a literal or a bracket or may divide. A comment or template literal that is
# never closed runs to the end of the file, and a quoted string to the end of its line,
# so the text after an opener stays masked.
JS_TOKEN = re.compile(
    r"""(?P<code>[^"'`/(){}\[\]]+)|(?P<comment>//[^\n\r\u2028\u2029]*|/\*[\s\S]*?(?:\*/|\Z))|(?P<mark>[\s\S])"""
)
JS_STRINGS = {
    quote: re.compile(
        quote + rf"[^{quote}\\\n]*(?:\\(?:\r\n|[\s\S]|\Z)[^{quote}\\\n]*)*(?:(?P<close>{quote})|(?=\n)|\Z)"
    )
    for quote in "\"'"
}
# Template text up to its closing backtick, a "${" or the end of the file.
JS_TEMPLATE_TEXT = re.compile(r"[^`\\$]*(?:(?:\\(?:[\s\S]|\Z)|\$(?!\{))[^`\\$]*)*")
# A regular expression literal. It never holds a line end, and a "/" inside a character
# class or after a backslash does not close it.
JS_REGEX = re.compile(
    r"/[^\\/\[\n\r\u2028\u2029]*(?:(?:\\[^\n\r\u2028\u2029]|\[[^\]\\\n\r\u2028\u2029]*"
    r"(?:\\[^\n\r\u2028\u2029][^\]\\\n\r\u2028\u2029]*)*\])[^\\/\[\n\r\u2028\u2029]*)*/[\w$]*"
)
JS_LINE_END = re.compile(r"[\n\r\u2028\u2029]")
# JavaScript white space and line ends: Python's, and the byte order mark U+FEFF.
JS_SPACE = (
    " \t\n\v\f\r\x1c\x1d\x1e\x1f\x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)
JS_NAME_END = re.compile(r"[\w$]+\Z")
# What follows the "/" of a JSX closing tag, as in </div> or </>.
JS_TAG_START = re.compile(r"[^\W\d]|[$>]")
# The head of a class, as in class A, class A extends B or class extends ns.Base, and
# of a function, as in function, function* f or async function f.
JS_CLASS_HEAD = re.compile(
    r"(?<![\w$.])class(?:\s+(?!extends\b)[\w$]+)?(?:\s+extends\s+[\w$]+(?:\s*\.\s*[\w$]+)*)?\Z"
)
JS_FUNCTION_HEAD = re.compile(r"(?<![\w$.])(?:async\s+)?function(?:(?:\s*\*\s*|\s+)[\w$]+|\s*\*)?\Z")
# A "/" after one of these keywords starts a regular expression, as after an operator.
JS_EXPRESSION_KEYWORDS = frozenset(
    (
        "await",
        "case",
        "default",
        "delete",
        "do",
        "else",
        "extends",
        "in",
        "instanceof",
        "new",
        "return",
        "throw",
        "typeof",
        "void",
        "yield",
    )
)
# A statement follows the ")" that closes the condition after one of these keywords.
JS_CONDITION_KEYWORDS = frozenset(("if", "for", "while", "with"))
# A "{" after one of these keywords opens a block.
JS_BLOCK_KEYWORDS = frozenset(("catch", "do", "else", "finally", "try"))
# A quote right after a name opens a string only after one of these words, as in the
# minified return"x" or import"y". After any other name, as in the JSX text Don't, it is
# an apostrophe.
JS_STRING_KEYWORDS = JS_EXPRESSION_KEYWORDS | frozenset(
    ("accessor", "as", "async", "from", "get", "import", "of", "set", "static")
)
# What follows a JSX attribute string in its tag: another attribute, a spread, ">" or "/>".
JS_ATTRIBUTE_AFTER = re.compile(r"\s*(?:/?>|\{|[^\W\d][\w$:.-]*[\s=/>{])")
JS_PLUS_AFTER = re.compile(r"\s*\+")
# Python counts CRLF and a lone CR as line ends, besides LF.
PYTHON_LINE_END = re.compile(r"\r\n?")
# A name starts only where no name character comes before it, so a long word is read
# once and not again from each of its characters, which took quadratic time.
JS_SECRET = re.compile(
    r"""(?:\b(?:const|let|var)\s+)?(?<![\w$])["']?(?P<name>[\w$]+)["']?\s*[:=]\s*(?P<literal>"(?:\\.|[^"\\])+"|'(?:\\.|[^'\\])+'|`(?:\\.|[^`\\])+`)"""
)
# C and C++ lexing: comments (with line continuations), raw strings, prefixed string and
# character literals, and numbers. An opener that is never closed still masks text: a
# block comment or raw string runs to the end of the file, a string or character literal
# to the end of its line. Numbers are matched only so that a C++14 digit separator, as in
# 1'000, is not read as the start of a character literal.
C_LEX = re.compile(
    r"""(?P<comment>//(?:\\\r?\n|[^\n])*|/\*[\s\S]*?(?:\*/|\Z))"""
    r"""|(?P<string>(?<![\w])(?:u8|[LuU])?R"(?P<delimiter>[^()\\\s"]{0,16})\([\s\S]*?(?:\)(?P=delimiter)"|\Z)"""
    r"""|(?:u8|[LuU])?"(?:\\\r?\n|\\[\s\S]?|[^"\\\n])*(?:"|(?=\n)|\Z))"""
    r"""|(?P<char>(?:u8|[LuU])?'(?:\\\r?\n|\\[\s\S]?|[^'\\\n])*(?:'|(?=\n)|\Z))"""
    r"""|(?P<number>(?<![\w.])\.?\d(?:[eEpP][+-]|'\w|[\w.])*)"""
)
C_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\r?\n|[^\n])*", re.M)
C_DEFINE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+(?P<name>[A-Za-z_$][\w$]*)(?P<body>(?:\\\r?\n|[^\n])*)", re.M
)
C_CONTINUATION = re.compile(r"\\\r?\n")
C_NOT_NEWLINE = re.compile(r"[^\n]")
C_NON_SPACE = re.compile(r"\S")
C_BRACKET = re.compile(r"[()\[\]{},]")
# Top-level tokens of a call argument. String literals are runs of '"' in the shape view.
C_TOKEN = re.compile(
    r"""(?P<space>\s+)|(?P<word>[A-Za-z_$][\w$]*)|(?P<literal>"+)|(?P<ellipsis>\.\.\.)|(?P<other>[\s\S])"""
)
# Calls that run a shell command, with the index of the command argument.
C_COMMAND_CALLS = dict.fromkeys(
    ("system", "popen", "_popen", "_wsystem", "_wpopen", "_tsystem", "_tpopen"), 0
)
# printf-family calls, with the index of the format argument. The v variants such as
# vprintf are left out because they forward a format that a wrapper function received.
C_FORMAT_CALLS = {
    **dict.fromkeys(("printf", "wprintf", "_tprintf"), 0),
    **dict.fromkeys(("fprintf", "fwprintf", "_ftprintf", "dprintf", "sprintf", "asprintf", "syslog"), 1),
    **dict.fromkeys(("snprintf", "swprintf", "_snprintf", "_snwprintf"), 2),
}
# String copies that are not given the size of their destination, with the index of the
# source argument.
C_COPY_CALLS = dict.fromkeys(
    (
        *("strcpy", "strcat", "stpcpy", "wcscpy", "wcscat", "wcpcpy"),
        *("_tcscpy", "_tcscat", "_mbscpy", "_mbscat"),
        *("lstrcpy", "lstrcpyA", "lstrcpyW", "lstrcat", "lstrcatA", "lstrcatW"),
    ),
    1,
)
# Formatted writes that are not given the size of their destination, with the index of
# the format argument: sprintf, vsprintf and their Windows TCHAR and wsprintf forms.
C_WRITE_CALLS = dict.fromkeys(
    (
        *("sprintf", "vsprintf", "_stprintf", "_vstprintf"),
        *("wsprintf", "wsprintfA", "wsprintfW", "wvsprintf", "wvsprintfA", "wvsprintfW"),
    ),
    1,
)
# Reads into a buffer, with the index of the scanf format argument. gets and its wide and
# TCHAR forms take no format and never limit their input. As with printf, the v variants
# such as vscanf are left out because they forward a format.
C_READ_CALLS = {
    **dict.fromkeys(("gets", "_getws", "_getts"), None),
    **dict.fromkeys(("scanf", "wscanf", "_tscanf"), 0),
    **dict.fromkeys(("fscanf", "fwscanf", "_ftscanf", "sscanf", "swscanf", "_stscanf"), 1),
}
C_RULE_CALLS = {
    "command-execution": C_COMMAND_CALLS,
    "format-string": C_FORMAT_CALLS,
    "unbounded-copy": C_COPY_CALLS,
    "unbounded-write": C_WRITE_CALLS,
    "unbounded-read": C_READ_CALLS,
}
# A word boundary and no "$" before the name, which is what (?<![\w$]) means here. Written
# this way, the regex engine skips text that cannot start a name much faster.
C_CALL = re.compile(
    r"\b(?<!\$)(?P<name>"
    + "|".join(sorted({name for calls in C_RULE_CALLS.values() for name in calls}, key=len, reverse=True))
    + r")\s*\("
)
# Calls whose result is a translation of literal arguments, with the indexes that must be
# literal: the gettext lookups. A translation keeps the conversions of a format, but its
# length can differ from the original.
C_TRANSLATIONS = {
    **dict.fromkeys(("_", "gettext"), (0,)),
    **dict.fromkeys(("dgettext", "dcgettext"), (1,)),
    "ngettext": (0, 1),
    **dict.fromkeys(("dngettext", "dcngettext"), (1, 2)),
}
# Macros whose result is their literal argument or its wide form, so its length is kept:
# gettext's N_, which only marks a literal for translation, and the Windows TEXT and _T.
C_FIXED_WRAPPERS = dict.fromkeys(("N_", "_T", "_TEXT", "__T", "TEXT", "__TEXT"), (0,))
C_LITERAL_WRAPPERS = {**C_TRANSLATIONS, **C_FIXED_WRAPPERS}
# inttypes.h macros that complete an integer conversion, as in "%" PRIu64 or "%" SCNd32.
C_INTEGER_MACRO = re.compile(
    r"(?:PRI|SCN)[bBdiouxX](?:8|16|32|64|LEAST(?:8|16|32|64)|FAST(?:8|16|32|64)|MAX|PTR)"
)
# One string literal, with or without a prefix, as C_LEX matched it. A literal that is
# never closed does not match.
C_STRING_VALUE = re.compile(
    r"""(?:u8|[LuU])?(?:R"(?P<delimiter>[^()\\\s"]{0,16})\((?P<raw>[\s\S]*)\)(?P=delimiter)\""""
    r"""|"(?P<body>(?:\\[\s\S]|[^"\\])*)")"""
)
# Escapes in a string literal, with the C++23 delimited and named forms such as \x{25}
# and \N{PERCENT SIGN}. No Unicode name is longer than 88 characters, and the limit keeps
# a line of unclosed \N{ escapes from being read again for each of them.
C_ESCAPE = re.compile(
    r"\\(?:(?P<octal>[0-7]{1,3})|o\{(?P<braced_octal>[0-7]+)\}|x\{(?P<braced_hex>[0-9A-Fa-f]+)\}"
    r"|x(?P<hex>[0-9A-Fa-f]+)|u\{(?P<braced_short>[0-9A-Fa-f]+)\}|u(?P<short>[0-9A-Fa-f]{4})"
    r"|U(?P<long>[0-9A-Fa-f]{8})|N\{(?P<named>[^}\n]{0,100})\}|(?P<char>[\s\S]))"
)
C_SIMPLE_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
# The largest code unit of a literal by its prefix: a narrow or u8 literal has 8 bits and
# a u literal 16. U literals have 32 bits, and L literals 16 or 32 by platform, so their
# escapes are read whole.
C_CODE_UNIT_MASKS = {"": 0xFF, "u8": 0xFF, "u": 0xFFFF}
# Length modifiers of printf and scanf conversions: C, the Microsoft I, I32, I64 and w,
# glibc's q, and the C23 wN, wfN, H, D and DD. glibc also reads Z as a length, but MSVC
# reads %Z as a conversion that prints a counted string of any length, so Z is left out.
# The conversion patterns are ASCII only, so a digit from another script is not a width.
C_LENGTH = r"(?:hh|ll|I64|I32|wf?\d+|DD|[hljztLqwIHD])?"
# One printf conversion: argument position, flags (with glibc's ' and I), width,
# precision, length and the conversion character.
C_PRINTF_CONVERSION = re.compile(
    r"%(?:\d+\$)?[-+ #0'I]*(?P<width>\*(?:\d+\$)?|\d*)(?:\.(?P<precision>\*(?:\d+\$)?|\d*))?"
    + C_LENGTH
    + r"(?P<conversion>[\s\S]?)",
    re.ASCII,
)
# printf conversions whose length has a maximum that the format sets, unless a width or
# precision comes from an argument: integers, characters, pointers, %n, %%, and the
# exponent and hexadecimal forms of floating point numbers. %f is not one of them, because
# it prints every digit of the integer part, which is 309 digits for the largest double.
C_SHORT_CONVERSIONS = frozenset("diouxXbBcCpn%eEgGaA")
# One scanf conversion: argument position, flags (* suppresses the assignment, glibc also
# takes ' and I), width, the POSIX m (allocate) modifier, length and the conversion
# character, with the whole scanset of a %[ conversion.
C_SCANF_CONVERSION = re.compile(
    r"%(?:\d+\$)?(?P<flags>[*'I]*)(?P<width>\d*)(?P<allocate>m)?"
    + C_LENGTH
    + r"(?P<conversion>\[\^?\]?[^\]]*\]?|[\s\S]?)",
    re.ASCII,
)
C_MAX_TEXTS = 8
# Predefined macros that expand to a string literal.
C_STRING_CONSTANTS = frozenset(
    ("__FILE__", "__DATE__", "__TIME__", "__TIMESTAMP__", "__BASE_FILE__", "__FILE_NAME__")
)
# system(NULL) only asks whether a shell exists.
C_NULL_ARGUMENTS = {"NULL", "nullptr", "0"}
# Identifiers that can come directly before a call. Any other identifier before the
# name, such as a return type, marks a declaration rather than a call.
C_CALL_PREFIX_WORDS = {
    "return",
    "else",
    "do",
    "throw",
    "case",
    "co_return",
    "co_yield",
    "co_await",
    "not",
    "and",
    "or",
    "xor",
}
# Keywords that can stand next to another identifier inside an expression. Any other two
# identifiers separated only by whitespace, as in "const char *fmt", mark parameters.
C_EXPRESSION_WORDS = {
    "sizeof",
    "alignof",
    "_Alignof",
    "__alignof__",
    "new",
    "delete",
    "throw",
    "co_await",
    "not",
    "and",
    "or",
    "xor",
    "bitand",
    "bitor",
    "compl",
    "not_eq",
    "operator",
    "typename",
    "template",
}
C_DECLARATOR_CHARS = "*& \t\n\r\x0b\x0c"
C_CONTEXT_CHARS = 256
C_MAX_NESTING = 8
LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
}
SOURCE_LANGUAGES = tuple(dict.fromkeys(LANGUAGES.values()))
# Directory scans read C and C++ only when asked, so existing results stay the same.
DEFAULT_LANGUAGES = ("python", "javascript")
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
RULES = {
    "sql-construction": (
        "Dynamic SQL string construction",
        "high",
        "A03:2021",
        "Injection",
        "A SQL keyword occurs in a constructed string. Data origin and database execution are not proven.",
        "Use bound query parameters for values and allowlist any dynamic identifiers.",
    ),
    "eval": (
        "Use of eval",
        "high",
        "A03:2021",
        "Injection",
        "An eval call may interpret executable input. Whether input is attacker-controlled requires manual review.",
        "Replace eval with explicit parsing or a fixed allowlist of operations; do not execute untrusted text.",
    ),
    "hardcoded-secret": (
        "Possible hardcoded secret",
        "high",
        "A07:2021",
        "Identification and Authentication Failures",
        "A secret-like name has a literal value. Determine whether it is an active credential or a harmless fixture.",
        "Remove active credentials from source, rotate any exposed value, and load secrets from an appropriate environment or secret store.",
    ),
    "command-execution": (
        "Shell command from a non-literal value",
        "high",
        "A03:2021",
        "Injection",
        "A system or popen call runs a command that is not a string literal. Whether external data reaches the shell requires manual review.",
        "Avoid the shell. Run a fixed program with an explicit argument array, for example with execve or posix_spawn, and validate each argument against an allowlist.",
    ),
    "format-string": (
        "Non-literal format string",
        "high",
        "A03:2021",
        "Injection",
        "A printf-family call takes its format from a value that is not a string literal. If external data reaches it, format directives can read or write memory.",
        'Use a literal format and pass external text as an argument, for example with "%s". Compiler warnings such as -Wformat-security and -Wformat-nonliteral find more cases with type information.',
    ),
    "unbounded-copy": (
        "String copy without a size limit",
        "high",
        "A03:2021",
        "Injection",
        "A strcpy or strcat-family call copies a string that is not a literal, and the call is not given the size of its destination. A longer string writes past the end of the buffer.",
        "Copy with a call that takes the destination size and check for truncation, for example snprintf, or strlcpy and strlcat where available, or use std::string in C++. Building with -D_FORTIFY_SOURCE=2 or 3 stops some overflows at run time.",
    ),
    "unbounded-write": (
        "Formatted write without a size limit",
        "high",
        "A03:2021",
        "Injection",
        "A sprintf or vsprintf call is not given the size of its destination, and its format can print text of any length, such as a %s without a precision, a %f, a width or precision taken from an argument, or a format that is not a readable literal. Longer output writes past the end of the buffer.",
        "Use snprintf or vsnprintf with the size of the destination and check the result for truncation, or give each %s a precision such as %.32s. Building with -D_FORTIFY_SOURCE=2 or 3 stops some overflows at run time.",
    ),
    "unbounded-read": (
        "Input read without a size limit",
        "high",
        "A03:2021",
        "Injection",
        "A gets call, or a scanf-family %s or %[ conversion without a maximum field width, stores input of any length in a buffer. Longer input writes past the end of the buffer.",
        "Read lines with fgets and the size of the buffer instead of gets, and give each %s and %[ conversion a width one less than the buffer size, as in %63s for a 64-byte buffer.",
    ),
}


def _js_name_char(char):
    """Return whether char can be part of a JavaScript name.

    Besides letters, digits, "_" and "$", names hold combining marks such as Devanagari
    vowel signs and the zero-width joiners, which Python's \\w does not match.
    """
    if char.isascii():
        return char.isalnum() or char in "_$"
    return char in "\u200c\u200d" or ("_" + char).isidentifier()


def _js_word_before(code, end):
    """Return the name or keyword that ends at code[end], or its last eleven characters,
    which no keyword has, or "" when code[end] is no name character."""
    first = end + 1
    while first and end - first < 10 and _js_name_char(code[first - 1]):
        first -= 1
    return code[first : end + 1]


def _js_attribute_string_end(text, start, quote):
    """Return the end of the string at text[start] that does not close on its line, when
    it is a JSX attribute string, or None.

    A JSX attribute string, as in title="...", has no escapes and may span lines, unlike
    a JavaScript string. It counts as one when an attribute name and "=" come before it
    and another attribute, a spread, ">" or "/>" after it.
    """
    before = start - 1
    while before >= 0 and text[before] in " \t":
        before -= 1
    if before < 1 or text[before] != "=":
        return None
    before -= 1
    while before >= 0 and text[before] in " \t":
        before -= 1
    if before < 0 or not (_js_name_char(text[before]) or text[before] == "-"):
        return None
    close = text.find(quote, start + 1)
    if close < 0 or not JS_ATTRIBUTE_AFTER.match(text, close + 1):
        return None
    return close + 1


def _js_starts_expression(code, index, regex_ok, block):
    """Return whether the class or function keyword at code[index] starts an expression,
    as after an operator or return, rather than a declaration, as after ";", a block,
    export, or a value that ends the line before. regex_ok and block describe the code
    before the run, see _js_slash_after."""
    before = index - 1
    while before >= 0 and code[before] in JS_SPACE:
        before -= 1
    if before < 0:
        return regex_ok and not block
    if code[before] == ";":
        return False
    word = _js_word_before(code, before)
    return word in JS_EXPRESSION_KEYWORDS if word else True


def _js_slash_after(code, regex_ok, block):
    """Read the end of a run of JavaScript code that has no trailing white space.

    Return (regex_ok, paren, block): whether a "/" after the run starts a regular
    expression, what a "(" after it opens, and whether a "{" after it opens a block
    rather than an object literal. paren is True for the condition of if, for, while,
    with or for await, which a statement follows, None for the parameters of a function
    expression, whose body ends like an object literal, and False for any other. The
    regex_ok and block arguments give the same for the code before the run.

    A "/" divides after a name or a number, unless the name is a keyword that precedes
    an expression and not a property name, and after a postfix ++ or -- or a number
    that ends with its decimal point. After any other operator or punctuation it starts
    an expression. After a value "of" is the keyword of a for-of loop, which an
    expression follows, and elsewhere a name. A "{" opens a block after ";", "=>",
    else, do, try, catch, finally and the head of a class declaration, and an object
    literal after other code.
    """
    head = code[-256:]
    offset = len(code) - len(head)
    if "function" in head:
        function = JS_FUNCTION_HEAD.search(head)
        if function is not None:
            expression = _js_starts_expression(code, offset + function.start(), regex_ok, block)
            return False, None if expression else False, False
    if "class" in head:
        declaration = JS_CLASS_HEAD.search(head)
        if declaration is not None:
            expression = _js_starts_expression(code, offset + declaration.start(), regex_ok, block)
            return False, False, not expression
    last = code[-1]
    tail = code[-11:]
    name = JS_NAME_END.search(tail)
    if name is None:
        if _js_name_char(last):
            # A name that ends with a character outside \w, such as a combining mark.
            return False, False, False
        if last == ";" or code.endswith("=>"):
            return True, False, True
        return not (code.endswith(("++", "--")) or (last == "." and code[-2:-1].isdigit())), False, False
    index = len(code) - len(tail) + name.start()
    # No keyword is longer than ten characters, and a private name such as #delete is
    # none either.
    if index and (code[index - 1] == "#" or _js_name_char(code[index - 1])):
        return False, False, False
    before = index - 1
    while before >= 0 and code[before] in JS_SPACE:
        before -= 1
    if before >= 0 and code[before] == "." and code[before - 1 : before] != ".":
        return False, False, False
    word = name[0]
    if word == "of":
        if before < 0:
            return not regex_ok, False, False
        if not _js_name_char(code[before]):
            return code.endswith(("++", "--"), 0, before + 1), False, False
        return _js_word_before(code, before) not in JS_EXPRESSION_KEYWORDS, False, False
    if word == "await" and _js_word_before(code, before) == "for":
        if before < 3 or code[before - 3] != ".":
            return True, True, False
    return word in JS_EXPRESSION_KEYWORDS, word in JS_CONDITION_KEYWORDS, word in JS_BLOCK_KEYWORDS


def javascript_spans(text):
    """Find the comments and literals of JavaScript source, as (start, end, kind).

    kind is "comment", "string" for a quoted string, "template" for a whole template
    literal, "substitution" for each "${...}" in a template, or "regex" for a regular
    expression literal. The spans inside a substitution come before the spans of the
    substitution and its template, which cover them.

    Whether "/" divides or starts a regular expression depends on the code before it,
    see _js_slash_after. After ")" it divides, unless the parenthesis closes the
    condition of if, for, while or with. After "}" it starts an expression when the
    brace closes a block and divides when it closes an object literal or the body of a
    function or class expression. A "{" opens a block after ")", after the "}" of a
    block, at the start and where _js_slash_after says so, and elsewhere an object
    literal, as in JSX attributes and children. A "/" between "<" and a name or ">", as
    in the JSX closing tag </div>, does not start a regular expression. A regular
    expression never spans lines, so a "/" that closes none on its line divides, and so
    does any later "/" on that line. Trying each again could take quadratic time.

    A quote right after a name opens a string only when the name is one of
    JS_STRING_KEYWORDS, and a string that does not close on its line may be a JSX
    attribute string, see _js_attribute_string_end.
    """
    spans = []
    # For each "{" whether it opens a block, or (template start, "${" start) for a
    # substitution.
    braces = []
    parens = []  # what each open parenthesis holds, see _js_slash_after
    regex_ok, paren, block, regex_from = True, False, True, 0
    position, length = 0, len(text)
    if text.startswith("#!"):
        # A hashbang line, as in "#!/usr/bin/env node", is a comment.
        line_end = JS_LINE_END.search(text)
        position = line_end.start() if line_end else length
        spans.append((0, position, "comment"))
    while position < length:
        match = JS_TOKEN.match(text, position)
        start, position = match.span()
        if match.lastgroup == "code":
            code = match[0].rstrip(JS_SPACE)
            if code:
                regex_ok, paren, block = _js_slash_after(code, regex_ok, block)
            continue
        if match.lastgroup == "comment":
            spans.append((start, position, "comment"))
            continue
        mark, template = match[0], None
        if mark in "\"'":
            if (
                start
                and _js_name_char(text[start - 1])
                and _js_word_before(text, start - 1) not in JS_STRING_KEYWORDS
            ):
                # An apostrophe, as in the JSX text Don't, opens no string.
                continue
            string = JS_STRINGS[mark].match(text, start)
            position = string.end()
            if string["close"] is None:
                position = _js_attribute_string_end(text, start, mark) or position
            spans.append((start, position, "string"))
            regex_ok = block = False
        elif mark == "/":
            literal = None
            closing_tag = text[start - 1 : start] == "<" and JS_TAG_START.match(text, position)
            if regex_ok and start >= regex_from and not closing_tag:
                literal = JS_REGEX.match(text, start)
                if literal is None:
                    line_end = JS_LINE_END.search(text, start)
                    regex_from = line_end.start() if line_end else length
            if literal:
                position = literal.end()
                spans.append((start, position, "regex"))
            regex_ok, block = literal is None, False
        elif mark == "`":
            template = start
        elif mark == "(":
            parens.append(paren)
            regex_ok, block = True, False
        elif mark == ")":
            held = parens.pop() if parens else False
            regex_ok, block = held is True, held is not None
        elif mark == "[":
            regex_ok, block = True, False
        elif mark == "]":
            regex_ok = block = False
        elif mark == "{":
            # A "{" right after this one opens the same kind.
            braces.append(block)
            regex_ok = True
        elif braces and isinstance(braces[-1], tuple):
            # This "}" ends a substitution, and its template goes on.
            template, opened = braces.pop()
            spans.append((opened, position, "substitution"))
        else:
            # A "{" right after this one opens the same kind again.
            regex_ok = block = braces.pop() if braces else True
        paren = False
        if template is not None:
            position = JS_TEMPLATE_TEXT.match(text, position).end()
            if position == length:
                spans.append((template, length, "template"))
            elif text[position] == "`":
                position += 1
                spans.append((template, position, "template"))
                regex_ok = block = False
            else:
                braces.append((template, position))
                position += 2
                regex_ok, block = True, False
    # A template whose substitution is still open runs to the end of the file, and so
    # does that substitution.
    for brace in braces:
        if isinstance(brace, tuple):
            spans += ((brace[0], length, "template"), (brace[1], length, "substitution"))
    return spans


def _merged(spans):
    """Sort (start, end) spans and join the ones that overlap or touch."""
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def _blanked(text, spans):
    """Return text with the characters of each span turned into spaces, except line ends."""
    pieces, cursor = [], 0
    for start, end in _merged(spans):
        pieces += (text[cursor:start], C_NOT_NEWLINE.sub(" ", text[start:end]))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def safe_source_lines(text, language, js_spans=None):
    """Mask complete string spans before selecting lines, including multiline literals.

    Lines end at "\\n" alone, as the JavaScript and C rules count them. Python text has
    its CRLF and CR line ends turned into "\\n" first, because the Python parser counts
    those too. Form feeds and Unicode line separators such as U+2028 never end a line,
    so each line and its masks match the line numbers that the rules report. JavaScript
    regular expression literals are masked like strings. js_spans can pass the
    javascript_spans of the text, so the rules and the evidence lex it once.
    """
    spans = []
    if language == "python":
        text = PYTHON_LINE_END.sub("\n", text)
        lines = text.split("\n")
        offsets, cursor = [], 0
        for line in lines:
            offsets.append(cursor)
            cursor += len(line) + 1
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.JoinedStr) or (
                isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))
            ):
                # AST columns are UTF-8 byte offsets; convert to character offsets.
                start = offsets[node.lineno - 1] + len(
                    lines[node.lineno - 1].encode()[: node.col_offset].decode()
                )
                end = offsets[node.end_lineno - 1] + len(
                    lines[node.end_lineno - 1].encode()[: node.end_col_offset].decode()
                )
                spans.append((start, end))
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                spans.append(
                    (offsets[token.start[0] - 1] + token.start[1], offsets[token.end[0] - 1] + token.end[1])
                )
    elif language == "javascript":
        if js_spans is None:
            js_spans = javascript_spans(text)
        spans = [(start, end) for start, end, _ in js_spans]
    else:
        spans = [(m.start(), m.end()) for m in C_LEX.finditer(text) if m.lastgroup != "number"]
    # One join keeps masking linear for files with many literals.
    pieces, cursor = [], 0
    for start, end in _merged(spans):
        pieces += (text[cursor:start], '"[REDACTED]"' + "\n" * text.count("\n", start, end))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces).split("\n")


def literal_secret(value):
    return (
        isinstance(value, str)
        and len(value) >= 4
        and not re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", value)
    )


def python_patterns(text):
    tree = ast.parse(text)
    matches = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "eval":
            matches.add((node.lineno, "eval"))
        dynamic = (
            (isinstance(node, ast.JoinedStr) and any(isinstance(c, ast.FormattedValue) for c in node.values))
            or (isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)))
            or (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
            )
        )
        if dynamic and any(
            isinstance(c, ast.Constant) and isinstance(c.value, str) and SQL_WORD.search(c.value)
            for c in ast.walk(node)
        ):
            matches.add((node.lineno, "sql-construction"))
        pairs = []
        if isinstance(node, ast.Assign):
            pairs = [(target.id, node.value) for target in node.targets if isinstance(target, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            pairs = [(node.target.id, node.value)]
        elif isinstance(node, ast.Dict):
            pairs = [
                (key.value, value)
                for key, value in zip(node.keys, node.values)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            ]
        for name, value in pairs:
            if SECRET_NAME.search(name) and isinstance(value, ast.Constant) and literal_secret(value.value):
                matches.add((value.lineno, "hardcoded-secret"))
    return matches


def javascript_patterns(text, spans=None):
    if spans is None:
        spans = javascript_spans(text)
    # The rules read the code without comments and regular expression literals, and the
    # eval rule also without strings and template literals.
    code = _blanked(text, [(start, end) for start, end, kind in spans if kind in ("comment", "regex")])
    no_strings = _blanked(
        code, [(start, end) for start, end, kind in spans if kind in ("string", "template")]
    )
    substitutions = sorted((start, end) for start, end, kind in spans if kind == "substitution")
    openers = [start for start, _ in substitutions]
    newlines = [match.start() for match in re.finditer("\n", text)]
    matches = set()
    for match in re.finditer(r"(?<![\w$])eval\s*\(", no_strings):
        matches.add((bisect.bisect_left(newlines, match.start()) + 1, "eval"))
    for match in JS_SECRET.finditer(code):
        if (
            SECRET_NAME.search(match["name"])
            and "${" not in match["literal"]
            and literal_secret(match["literal"][1:-1])
        ):
            matches.add((bisect.bisect_left(newlines, match.start()) + 1, "hardcoded-secret"))
    for start, end, kind in spans:
        if kind == "string":
            literal, substituted = code[start:end], False
        elif kind == "template":
            # A template is read without the code of its substitutions, which can hold
            # names such as replace or update, and nested literals, which count alone.
            pieces, cursor = [], start
            index = bisect.bisect_left(openers, start)
            while index < len(openers) and openers[index] < end:
                pieces.append(code[cursor : openers[index]])
                cursor = substitutions[index][1]
                index = bisect.bisect_left(openers, cursor)
            pieces.append(code[cursor:end])
            literal, substituted = " ".join(pieces), len(pieces) > 1
        else:
            continue
        if not SQL_WORD.search(literal):
            continue
        before = start
        while before and code[before - 1].isspace():
            before -= 1
        if substituted or JS_PLUS_AFTER.match(code, end) or code[before - 1 : before] == "+":
            matches.add((bisect.bisect_left(newlines, start) + 1, "sql-construction"))
    return matches


def _c_shape(text):
    """Return a same-length view of C source for matching calls, its macros and literals.

    Comments and character literals become spaces, every character of a string literal
    becomes '"' and preprocessor directives become spaces. Newlines stay in place, so
    offsets and line numbers match the original text. String macros are the predefined
    C_STRING_CONSTANTS and object-like macros whose every definition in the file is a
    literal by the rules of _c_literal, as in #define USAGE "usage: %s\\n". Fixed macros
    are those whose definitions are literal without a translation call, so their length
    is known. The literals are the (start, end) offsets of the string literals.
    """
    plain, flat, strings, cursor = [], [], [], 0
    for match in C_LEX.finditer(text):
        if match.lastgroup == "number":
            continue
        if match.lastgroup == "string":
            strings.append((match.start(), match.end()))
        gap, fill = text[cursor : match.start()], '"' if match.lastgroup == "string" else " "
        plain += (gap, C_NOT_NEWLINE.sub(fill, match[0]))
        # The flat view keeps each literal and comment on one line, because a directive
        # continues across a multiline comment or a continued string.
        flat += (gap, fill * len(match[0]))
        cursor = match.end()
    plain.append(text[cursor:])
    flat.append(text[cursor:])
    plain, flat, literal, fixed = "".join(plain), "".join(flat), {}, {}
    for match in C_DEFINE.finditer(flat):
        body = C_CONTINUATION.sub(" ", match["body"])
        brackets = _c_brackets(body)
        for found, wrappers in ((literal, C_LITERAL_WRAPPERS), (fixed, C_FIXED_WRAPPERS)):
            context = (*brackets, C_STRING_CONSTANTS, wrappers)
            strings_only = not body.startswith("(") and _c_literal(body, 0, len(body), context)
            found[match["name"]] = found.get(match["name"], True) and strings_only
    # Macro bodies are skipped: their arguments are only known where the macro expands.
    pieces, cursor = [], 0
    for match in C_DIRECTIVE.finditer(flat):
        pieces += (plain[cursor : match.start()], C_NOT_NEWLINE.sub(" ", plain[match.start() : match.end()]))
        cursor = match.end()
    pieces.append(plain[cursor:])
    return (
        "".join(pieces),
        C_STRING_CONSTANTS | {name for name, value in literal.items() if value},
        C_STRING_CONSTANTS | {name for name, value in fixed.items() if value},
        strings,
    )


def _c_trailing_word(text):
    start = len(text)
    while start and (text[start - 1].isalnum() or text[start - 1] in "_$"):
        start -= 1
    word = text[start:]
    return "" if word[:1].isdigit() else word


def _c_free_call(shape, start):
    """Classify the text before a matched name as a free call or not.

    Member calls (obj.printf, ptr->printf), names qualified by a namespace, class or
    template other than std, and declarations such as "int printf(" or "FILE *popen("
    are not free calls of the C library function.
    """
    before = shape[max(0, start - C_CONTEXT_CHARS) : start].rstrip()
    if before.endswith((".", "->")):
        return False
    if before.endswith("::"):
        head = before[:-2].rstrip()
        if head.endswith(">"):
            return False
        word = _c_trailing_word(head)
        return not word or word == "std" or word in C_CALL_PREFIX_WORDS
    if before.endswith("&&"):
        return True
    word = _c_trailing_word(before.rstrip(C_DECLARATOR_CHARS))
    return not word or word in C_CALL_PREFIX_WORDS


def _c_brackets(shape):
    """Map each opening bracket to its closing bracket and its top-level commas in one pass."""
    closing, commas, stack = {}, {}, []
    for match in C_BRACKET.finditer(shape):
        char, index = match[0], match.start()
        if char in "([{":
            stack.append(index)
        elif char == ",":
            if stack:
                commas.setdefault(stack[-1], []).append(index)
        elif stack:
            closing[stack.pop()] = index
    return closing, commas


def _c_arguments(shape, open_paren, closing, commas):
    """Return (start, end) spans of the call's arguments, or None if it is unbalanced."""
    end = closing.get(open_paren)
    if end is None:
        return None
    if not C_NON_SPACE.search(shape, open_paren + 1, end):
        return []
    bounds = [open_paren, *commas.get(open_paren, []), end]
    return [(left + 1, right) for left, right in zip(bounds, bounds[1:])]


def _c_tokens(shape, start, end, closing):
    """Return the non-space top-level tokens of shape[start:end] as (kind, text, start, stop).

    A bracketed group is a single "group" token whose text is its opening bracket.
    """
    tokens, position = [], start
    while position < end:
        stop = closing.get(position) if shape[position] in "([{" else None
        if stop is not None and stop < end:
            tokens.append(("group", shape[position], position, stop + 1))
            position = stop + 1
            continue
        token = C_TOKEN.match(shape, position, end)
        if token.lastgroup != "space":
            tokens.append((token.lastgroup, token[0], position, token.end()))
        position = token.end()
    return tokens


def _c_parameters(shape, spans, closing):
    """True when the parentheses hold parameters, as in "(const char *fmt, ...)".

    Words inside template arguments, as in static_cast<const char *>(text), do not count.
    """
    for start, end in spans:
        tokens = _c_tokens(shape, start, end, closing)
        if [kind for kind, *_ in tokens] == ["ellipsis"]:
            return True
        angle = 0
        for previous, (kind, text, *_) in zip([(None, "")] + tokens, tokens):
            if text == "<" and previous[0] == "word":
                angle += 1
            elif text == ">" and angle:
                angle -= 1
            elif not angle and kind == previous[0] == "word" and not {previous[1], text} & C_EXPRESSION_WORDS:
                return True
    return False


def _c_null(shape, start, end, closing, depth=0):
    """True for NULL, nullptr or 0, also in parentheses or after a cast, as in (char *)NULL."""
    tokens = _c_tokens(shape, start, end, closing)
    if not tokens or depth > C_MAX_NESTING or any(token[:2] != ("group", "(") for token in tokens[:-1]):
        return False
    kind, text, left, right = tokens[-1]
    if kind == "group" and text == "(":
        return len(tokens) == 1 and _c_null(shape, left + 1, right - 1, closing, depth + 1)
    return text in C_NULL_ARGUMENTS


def _c_literal(shape, start, end, context, depth=0):
    """True when shape[start:end] is built only from string literals.

    Adjacent literals, string macros, a macro joined to a literal (as in "%" PRIu64),
    parentheses, a cast of a literal and the wrapper calls keep an argument literal.
    context is (closing, commas, string macros, wrapper calls), and the wrapper calls map
    each name to the indexes of its arguments that must be literal.
    """
    closing, commas, macros, wrappers = context
    tokens = _c_tokens(shape, start, end, closing)
    none = (None, "", start, start)
    seen = False
    for index, (kind, text, left, right) in enumerate(tokens):
        previous = tokens[index - 1] if index else none
        following = tokens[index + 1] if index + 1 < len(tokens) else none
        if kind == "literal":
            seen = True
        elif kind == "word" and text in wrappers and following[:2] == ("group", "("):
            continue
        elif kind == "word" and text in macros:
            seen = True
        elif kind == "word" and "literal" in (previous[0], following[0]):
            continue
        elif kind == "group" and text == "(" and previous[0] == "word" and previous[1] in wrappers:
            spans = _c_arguments(shape, left, closing, commas) or []
            if depth >= C_MAX_NESTING or not all(
                i < len(spans) and _c_literal(shape, *spans[i], context, depth + 1)
                for i in wrappers[previous[1]]
            ):
                return False
            seen = True
        elif kind == "group" and text == "(" and following[0] == "literal":
            continue
        elif kind == "group" and text == "(" and depth < C_MAX_NESTING:
            if not _c_literal(shape, left + 1, right - 1, context, depth + 1):
                return False
            seen = True
        else:
            return False
    return seen


def _c_escape(match, mask=None):
    """Return the character that one C_ESCAPE match stands for, or U+FFFD when it has none.

    mask is the largest code unit of the literal, or None when it holds every character.
    An octal or hexadecimal escape above it keeps only its low bits, as in GCC, which
    warns about such an escape. Clang and MSVC reject it.
    """
    if match["named"] is not None:
        try:
            return unicodedata.lookup(match["named"])
        # An unknown name raises KeyError, and a lone surrogate in it a UnicodeError.
        except (KeyError, ValueError):
            return "\ufffd"
    octal = match["octal"] or match["braced_octal"]
    hexadecimal = match["hex"] or match["braced_hex"]
    number = octal or hexadecimal or match["short"] or match["braced_short"] or match["long"]
    if number is None:
        return C_SIMPLE_ESCAPES.get(match["char"], match["char"])
    # Leading zeros keep the value, as in \x000000025, which is still "%".
    digits, base = number.lstrip("0") or "0", 8 if octal else 16
    if mask is not None and (octal or hexadecimal):
        # The last eight digits hold every bit that a mask of up to 16 bits keeps.
        return chr(int(digits[-8:], base) & mask)
    if len(digits) > 8:
        return "\ufffd"
    value = int(digits, base)
    return chr(value) if value < 0x110000 else "\ufffd"


def _c_string_value(literal):
    """Return the characters of one C string literal, or None when it is never closed."""
    match = C_STRING_VALUE.fullmatch(literal)
    if not match:
        return None
    if match["body"] is None:
        return match["raw"]
    mask = C_CODE_UNIT_MASKS.get(literal[: literal.index('"')])
    # Line splicing comes before escapes, as in the translation phases of C.
    return C_ESCAPE.sub(lambda escape: _c_escape(escape, mask), C_CONTINUATION.sub("", match["body"]))


def _c_texts(view, start, end, wrappers, depth=0):
    """Return the texts that the format shape[start:end] can have, or None when unknown.

    Literals are decoded, an inttypes.h PRI or SCN macro reads as the integer conversion it
    completes, and parentheses, casts and the calls in wrappers are followed, each call as
    every choice of its literal arguments. Any other macro or value makes the text unknown.
    The whole format ends at its first null character, as the C function reads it. view
    is (text, shape, closing, commas, literal starts, literal ends).
    """
    text, shape, closing, commas, starts, ends = view
    tokens = _c_tokens(shape, start, end, closing)
    if not tokens or depth > C_MAX_NESTING:
        return None
    none = (None, "", start, start)
    texts, done = [[]], start
    for index, (kind, value, left, right) in enumerate(tokens):
        previous = tokens[index - 1] if index else none
        following = tokens[index + 1] if index + 1 < len(tokens) else none
        if kind == "literal":
            # A literal that spans lines is split into tokens there, so read it once.
            pieces, position = [], max(0, bisect.bisect_right(starts, left) - 1)
            while position < len(starts) and starts[position] < right:
                if ends[position] > left and starts[position] >= done:
                    piece = _c_string_value(text[starts[position] : ends[position]])
                    if piece is None:
                        return None
                    pieces.append(piece)
                    done = ends[position]
                position += 1
            choices = ["".join(pieces)]
        elif kind == "word" and C_INTEGER_MACRO.fullmatch(value):
            choices = ["d"]
        elif kind == "word" and value in wrappers and following[:2] == ("group", "("):
            continue
        elif kind == "group" and value == "(" and previous[0] == "word" and previous[1] in wrappers:
            spans = _c_arguments(shape, left, closing, commas) or []
            choices = []
            for position in wrappers[previous[1]]:
                found = position < len(spans) and _c_texts(view, *spans[position], wrappers, depth + 1)
                if not found:
                    return None
                choices += found
        elif kind == "group" and value == "(" and following[0] == "literal":
            continue
        elif kind == "group" and value == "(":
            choices = _c_texts(view, left + 1, right - 1, wrappers, depth + 1)
            if choices is None:
                return None
        else:
            return None
        if len(choices) == 1:
            for pieces in texts:
                pieces.append(choices[0])
        elif len(texts) * len(choices) > C_MAX_TEXTS:
            return None
        else:
            texts = [[*pieces, choice] for pieces in texts for choice in choices]
    joined = ["".join(pieces) for pieces in texts]
    # Only the whole format ends at a null character, after its pieces are joined.
    return [whole.split("\0", 1)[0] for whole in joined] if depth == 0 else joined


def _c_printf_short(format_text):
    """True when every conversion of a printf format has a maximum length that it sets."""
    for match in C_PRINTF_CONVERSION.finditer(format_text):
        width, precision, conversion = match["width"], match["precision"], match["conversion"]
        if width.startswith("*") or (precision or "").startswith("*"):
            return False
        if conversion in ("s", "S"):
            if precision is None:
                return False
        elif conversion not in C_SHORT_CONVERSIONS:
            return False
    return True


def _c_scanf_unbounded(format_text):
    """True when a scanf format stores a string without a maximum field width."""
    for match in C_SCANF_CONVERSION.finditer(format_text):
        if (
            match["conversion"][:1] in ("s", "S", "[")
            and "*" not in match["flags"]
            and not match["allocate"]
            # glibc reads a width of 0 as no width.
            and not match["width"].strip("0")
        ):
            return True
    return False


def _c_reported(rule, index, spans, shape, contexts, view):
    """True when rule reports a call of one of its functions with these argument spans."""
    context, fixed = contexts

    def literal(position, using=context):
        return _c_literal(shape, *spans[position], using)

    if rule == "unbounded-copy":
        # A translation can be longer than its original, so only a fixed literal is safe.
        return len(spans) == 2 and not literal(0, fixed) and not literal(index, fixed)
    if index is None:
        return len(spans) == 1 and not literal(0)
    # A literal before the key position means another overload or a project macro, such
    # as the C++ swprintf(buffer, format, ...) form, so the call is left alone.
    if index >= len(spans) or _c_null(shape, *spans[index], context[0]) or any(map(literal, range(index))):
        return False
    if rule in ("command-execution", "format-string"):
        return not literal(index)
    if rule == "unbounded-write":
        # As for copies, a translated format can be longer than its original.
        texts = _c_texts(view, *spans[index], C_FIXED_WRAPPERS)
        return texts is None or not all(map(_c_printf_short, texts))
    # Translators keep the conversions of a format, so a translated scanf format is read as
    # its original, and a format that cannot be read is left alone.
    texts = _c_texts(view, *spans[index], C_LITERAL_WRAPPERS)
    return texts is not None and any(map(_c_scanf_unbounded, texts))


def c_patterns(text):
    """Find the calls that the C and C++ rules in C_RULE_CALLS report, as (line, rule)."""
    shape, macros, fixed, strings = _c_shape(text)
    closing, commas = _c_brackets(shape)
    contexts = ((closing, commas, macros, C_LITERAL_WRAPPERS), (closing, commas, fixed, C_FIXED_WRAPPERS))
    view = (text, shape, closing, commas, [start for start, _ in strings], [end for _, end in strings])
    newlines = [match.start() for match in re.finditer("\n", text)]
    matches = set()
    for match in C_CALL.finditer(shape):
        name = match["name"]
        if not _c_free_call(shape, match.start()):
            continue
        spans = _c_arguments(shape, match.end() - 1, closing, commas)
        if not spans or _c_parameters(shape, spans, closing):
            continue
        line = bisect.bisect_left(newlines, match.start()) + 1
        for rule, calls in C_RULE_CALLS.items():
            if name in calls and _c_reported(rule, calls[name], spans, shape, contexts, view):
                matches.add((line, rule))
    return matches


def source_language(path):
    """Return the language of a source path by its extension, or None.

    As in GCC, the upper-case .C and .H extensions are C++.
    """
    suffix = Path(path).suffix
    return "cpp" if suffix in (".C", ".H") else LANGUAGES.get(suffix.lower())


def source_files(root, languages, errors, limitations):
    """Yield an Entry for the file root, or for each file under the folder root whose
    extension belongs to one of languages, links and files that are not regular included.

    See appsec.walk.walk for how folders are opened, which links are left out, and how
    folders that cannot be read or lie too deep are noted while the walk goes on.
    """
    if root.is_file():
        yield Entry(root.name, FILE, os.fspath(root))
        return
    # Closing this generator closes the walk and its folders at once.
    with closing(walk(root, IGNORE_DIRS, errors, limitations)) as entries:
        for entry in entries:
            if source_language(entry.path) in languages:
                yield entry


def run_source_scan(
    source,
    repository,
    *,
    languages=None,
    max_files=500,
    max_file_bytes=1_000_000,
    max_total_bytes=10_000_000,
):
    """Scan one supported file, or the files of the selected languages in a directory.

    Directories default to DEFAULT_LANGUAGES. A single file is scanned by its extension
    unless languages is given and leaves that language out.
    """
    supplied = Path(source).expanduser()
    if supplied.is_symlink() or not supplied.exists() or not (supplied.is_file() or supplied.is_dir()):
        raise InputError("Source must be an explicit existing regular file or directory, not a symlink")
    root = supplied.resolve()
    if isinstance(languages, str):
        languages = (languages,)
    selected = DEFAULT_LANGUAGES if languages is None else tuple(languages)
    if not selected or not set(selected) <= set(SOURCE_LANGUAGES):
        raise InputError("Source languages must be python, javascript, c or cpp")
    if root.is_file() and source_language(root) is None:
        raise InputError("Source files must be Python, JavaScript, C or C++")
    if root.is_file() and languages is not None and source_language(root) not in selected:
        raise InputError("Source file language is not selected")
    for name, value, highest in (
        ("max_files", max_files, 10_000),
        ("max_file_bytes", max_file_bytes, 10_000_000),
        ("max_total_bytes", max_total_bytes, 100_000_000),
    ):
        if not within(value, 1, highest):
            raise InputError(f"{name} must be between 1 and {highest}")
    base = root if root.is_dir() else root.parent
    scan_id = repository.start_scan(display_path(str(supplied)), "SAST")
    errors, limitations, scanned, total = [], [], 0, 0
    entries = source_files(root, selected, errors, limitations)
    try:
        for index, entry in enumerate(entries):
            if index >= max_files:
                limitations.append("Source file count limit reached.")
                break
            relative = display_path(entry.path)
            if entry.kind != FILE:
                limitations.append(f"Skipped symlink/nonregular source: {relative}")
                continue
            try:
                # A file found by path, as on Windows, can lead outside the folder through a
                # folder swapped for a link or junction after it was listed. Checking where
                # the path leads just before the open keeps that window short.
                if entry.dir_fd is None and not Path(os.path.realpath(entry.name)).is_relative_to(base):
                    limitations.append(f"Skipped symlink/nonregular source: {relative}")
                    continue
                # Where the system allows, the open does not follow a link or wait for a
                # FIFO writer, and the file is judged by what was opened.
                fd = entry.open()
                try:
                    info = os.fstat(fd)
                    regular = stat.S_ISREG(info.st_mode)
                    small = info.st_size <= max_file_bytes
                    raw = read_at_most(fd, max_file_bytes + 1) if regular and small else b""
                finally:
                    os.close(fd)
                if not regular:
                    limitations.append(f"Skipped symlink/nonregular source: {relative}")
                    continue
                if not small:
                    limitations.append(f"Skipped oversized source: {relative}")
                    continue
                if len(raw) > max_file_bytes:
                    limitations.append(f"Source grew beyond byte limit: {relative}")
                    continue
                total += len(raw)
                if total > max_total_bytes:
                    limitations.append("Source total byte limit reached.")
                    break
                # A UTF-8 byte order mark is not source text, and ast.parse rejects it.
                text = raw.decode("utf-8-sig")
                language = source_language(entry.path)
                spans = None
                if language == "python":
                    patterns = python_patterns(text)
                elif language == "javascript":
                    # The rules and the evidence read the same comments and literals.
                    spans = javascript_spans(text)
                    patterns = javascript_patterns(text, spans)
                else:
                    patterns = c_patterns(text)
                lines = safe_source_lines(text, language, spans)
                # Gather snippets only after matching. Literals and comments are masked.
                for line, rule in sorted(patterns):
                    title, severity, category, name, explanation, remediation = RULES[rule]
                    repository.add_finding(
                        scan_id,
                        finding(
                            "sast." + rule,
                            title,
                            location("SAST", file_path=relative, line=line, pattern_id=rule),
                            severity=severity,
                            confidence="suspected",
                            category=category,
                            name=name,
                            description=explanation
                            + " Suspected indicator; manual review required. No data-flow analysis was performed.",
                            remediation=remediation,
                            reproduction_steps=[
                                f"Review {relative} at line {line} without executing the source.",
                                "Trace data origin and usage manually; determine exploitability in the application's context.",
                            ],
                            evidence={
                                "source": lines[line - 1].strip()[:350],
                                "observations": [
                                    explanation,
                                    "Quoted source literals are withheld from evidence.",
                                ],
                                "verification": {
                                    "method": "static-pattern",
                                    "pattern_id": rule,
                                    "language": language,
                                    "executed": False,
                                    "data_flow_analysis": False,
                                },
                            },
                        ),
                    )
                scanned += 1
            except (
                OSError,
                UnicodeError,
                SyntaxError,
                RecursionError,
                ValueError,
                tokenize.TokenError,
            ) as exc:
                # SyntaxError text may contain entire lines and hardcoded secrets.
                errors.append(f"Cannot analyze {relative}: {type(exc).__name__}; source detail withheld.")
        if not scanned and not errors:
            limitations.append("No supported source files were analyzed.")
    except KeyboardInterrupt:
        errors.append("Source scan interrupted by operator.")
    except OSError as exc:
        errors.append(f"Source traversal failed: {type(exc).__name__}")
    except Exception as exc:
        # Record the stop instead of a completed scan. The message can quote source text.
        errors.append(f"Source scan stopped by an unexpected {type(exc).__name__}; source detail withheld.")
    finally:
        # Close the folders that an early stop left open.
        entries.close()
        status = (
            ("partial" if scanned else "failed") if errors else ("partial" if limitations else "completed")
        )
        repository.finish_scan(scan_id, status, errors=errors, limitations=limitations)
    return scan_id
