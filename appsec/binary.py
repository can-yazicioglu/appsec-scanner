"""Read-only hardening checks for local ELF executables and shared libraries.

Files are parsed with bounded reads of their ELF header, program headers, dynamic
section, section headers and dynamic symbol table. Nothing is loaded, linked or
executed. Evidence records header facts and the C library function names that a
rule looked for, never other file content.
"""

import os
import stat
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .models import display_path, finding, location

ELF_MAGIC = b"\x7fELF"
# Library directories are scanned on purpose, so build and dist are not skipped here.
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}
# The Linux loader rejects program header tables over 64 KiB.
MAX_PROGRAM_HEADER_BYTES = 65_536
MAX_DYNAMIC_BYTES = 1_048_576
MAX_TABLE_BYTES = 67_108_864
MAX_COMMENT_BYTES = 65_536
# Longer than any name the checks compare. Cutting names there keeps a crafted string
# table from making every lookup search and copy megabytes.
MAX_NAME_BYTES = 256
# Opens never follow a final link and never wait for a FIFO writer.
FILE_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
)
DIRECTORY_FLAGS = FILE_FLAGS | getattr(os, "O_DIRECTORY", 0)
MAX_LISTED_NAMES = 12

ET_EXEC, ET_DYN = 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4
SHT_DYNSYM, SHT_NOBITS = 11, 8
SHF_EXECINSTR = 0x4
SHN_UNDEF, SHN_XINDEX = 0, 0xFFFF
STB_GLOBAL, STB_WEAK = 1, 2
STT_NOTYPE, STT_FUNC, STT_GNU_IFUNC = 0, 2, 10
DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_STRTAB, DT_STRSZ = 0, 1, 2, 5, 10
DT_JMPREL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 23, 24, 30, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000
# glibc defaults to a non-executable stack on PowerPC64, AArch64, RISC-V and LoongArch,
# and Linux does not make memory executable for their programs either.
NONEXEC_STACK_MACHINES = frozenset((21, 183, 243, 258))
MACHINES = {
    2: "SPARC",
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    22: "s390",
    40: "ARM",
    43: "SPARC V9",
    50: "IA-64",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
    258: "LoongArch",
}
CANARY_SYMBOLS = frozenset((b"__stack_chk_fail", b"__stack_chk_guard", b"__intel_security_cookie"))
# Functions that glibc 2.39 replaces with a checked __<name>_chk variant under
# _FORTIFY_SOURCE. __fdelt_chk backs the FD_SET macros and has no plain function.
FORTIFIABLE = frozenset(
    name.encode()
    for name in """
    asprintf confstr dprintf explicit_bzero fgets fgets_unlocked fgetws fgetws_unlocked fprintf fread
    fread_unlocked fwprintf getcwd getdomainname getgroups gethostname getlogin_r gets getwd longjmp
    mbsnrtowcs mbsrtowcs mbstowcs memcpy memmove mempcpy memset obstack_printf obstack_vprintf poll
    ppoll pread pread64 printf ptsname_r read readlink readlinkat realpath recv recvfrom snprintf
    sprintf stpcpy stpncpy strcat strcpy strlcat strlcpy strncat strncpy swprintf syslog ttyname_r
    vasprintf vdprintf vfprintf vfwprintf vprintf vsnprintf vsprintf vswprintf vsyslog vwprintf
    wcpcpy wcpncpy wcrtomb wcscat wcscpy wcslcat wcslcpy wcsncat wcsncpy wcsnrtombs wcsrtombs
    wcstombs wctomb wmemcpy wmemmove wmempcpy wmemset wprintf
    """.split()
)
GO_SECTIONS = frozenset((".go.buildinfo", ".note.go.buildid", ".gopclntab"))
# Only these section names are kept, however many sections a file has.
NAMED_SECTIONS = frozenset(name.encode() for name in GO_SECTIONS | {".comment", ".rodata"})
# Every Rust standard library reads this variable when a thread panics, and names the
# files of its own source tree for its panics. A C program rarely holds both.
RUST_MARKERS = (b"RUST_BACKTRACE", b"library/std/src/")
ELF_TYPES = {
    ET_EXEC: "EXEC (fixed-address executable)",
    ET_DYN: "DYN (position-independent executable or shared library)",
}
RULES = {
    "no-pie": (
        "Executable is not position independent",
        "low",
        "The file is a fixed-address executable (ELF type EXEC), so its code and data load at the same "
        "address on every run and address space layout randomization cannot move them. Return-oriented "
        "programming and other memory corruption exploits become more reliable.",
        "Compile with -fPIE and link with -pie, the default of current GCC and Clang packages on most Linux "
        "distributions, so the loader places the program at a random address.",
        "readelf -h shows Type: EXEC instead of DYN",
    ),
    "executable-stack": (
        "Executable stack",
        "medium",
        "The PT_GNU_STACK header marks the stack executable, or the header is missing, which the GNU C "
        "library treats as a request for executable stacks on most machines, including 32 and 64-bit x86 "
        "and 32-bit Arm. Code written into a stack buffer can then run directly.",
        "Link with -Wl,-z,noexecstack and give every assembly source a .note.GNU-stack section, for example "
        '.section .note.GNU-stack,"",@progbits. Remove code that needs an executable stack, such as GCC '
        "nested functions that use trampolines.",
        "readelf -lW shows a GNU_STACK line with flags RWE, or no GNU_STACK line at all",
    ),
    "writable-executable-segment": (
        "Writable and executable segment",
        "medium",
        "A loadable segment is mapped both writable and executable, so memory that a write bug can change "
        "is also memory the processor will run as code.",
        "Do not link with -N, --omagic or a linker script that merges code and data. Keep code read-only "
        "and data non-executable. GNU ld 2.39 and later warn about such segments.",
        "readelf -lW shows a LOAD line with flags RWE",
    ),
    "no-relro": (
        "No read-only relocations (RELRO)",
        "low",
        "The file has no PT_GNU_RELRO header, so the global offset table and other pointers that are "
        "filled in at startup stay writable for the whole run. A memory write bug can overwrite them to "
        "redirect calls.",
        "Link with -Wl,-z,relro, and with -Wl,-z,now for full RELRO, so these pointers become read-only "
        "once startup is complete.",
        "readelf -lW shows no GNU_RELRO line",
    ),
    "partial-relro": (
        "Partial RELRO leaves function addresses writable",
        "low",
        "The file has RELRO but is not linked for immediate binding, so the linker leaves the part of the "
        "global offset table that holds the addresses of called functions (.got.plt) outside the read-only "
        "region. It stays writable for the whole run, also where every function is bound at startup, as "
        "in static PIE programs and with musl. A memory write bug can overwrite an address to redirect "
        "a call.",
        "Link with -Wl,-z,relro -Wl,-z,now so the whole global offset table becomes read-only once "
        "startup is complete (full RELRO).",
        "readelf -dW shows JMPREL but no BIND_NOW entry and no NOW flag, while readelf -lW shows GNU_RELRO",
    ),
    "no-stack-protector": (
        "No stack protector",
        "low",
        "No dynamic symbol of the file refers to the stack protector (__stack_chk_fail, __stack_chk_guard "
        "or the Intel compiler's __intel_security_cookie), so overflows of stack buffers are not caught "
        "before a function returns. The "
        "file was probably built without -fstack-protector-strong, or with an option that left every "
        "function without a canary.",
        "Compile with -fstack-protector-strong, or -fstack-protector-all, and keep the option in release "
        "builds.",
        "readelf --dyn-syms -W lists none of __stack_chk_fail, __stack_chk_guard and "
        "__intel_security_cookie",
    ),
    "no-fortify": (
        "No FORTIFY_SOURCE checks",
        "low",
        "The file imports C library functions that glibc can check at run time, but no checked __*_chk "
        "variant, so _FORTIFY_SOURCE buffer size checks are not active. The file was probably built "
        "without -D_FORTIFY_SOURCE or without optimization, or no call had a buffer size known at "
        "compile time.",
        "Compile with -O2 and -D_FORTIFY_SOURCE=2 or 3, so glibc checks calls such as memcpy and strcpy "
        "against the size of buffers known at compile time.",
        "readelf --dyn-syms -W lists functions such as memcpy or strcpy but no __*_chk names",
    ),
}


class ElfError(ValueError):
    """Malformed ELF data. Messages are fixed text and never quote file content."""


@dataclass
class ElfFacts:
    """Header facts of one ELF executable or shared library."""

    bits: int
    big_endian: bool
    machine: int
    elf_type: int
    interpreter: bool = False
    dynamic: bool = False
    gnu_stack: int | None = None
    gnu_relro: bool = False
    rwx_segments: list = field(default_factory=list)
    bind_now: bool = False
    pie_flag: bool = False
    plt_relocations: bool = False
    needed: list | None = None
    sections: set | None = None
    debug_only: bool = False
    toolchain: str | None = None
    # None when the stack protector and FORTIFY checks ran or do not apply,
    # otherwise the reason they could not run.
    unchecked: str | None = None
    symbol_checks: bool = False
    canary: bool = False
    imported_functions: int = 0
    fortifiable: set = field(default_factory=set)
    checked_calls: int = 0

    @property
    def executable(self):
        return self.elf_type == ET_EXEC or self.interpreter or self.pie_flag

    @property
    def glibc(self):
        return any(name.startswith("libc.so.6") for name in self.needed or ())


def _read(fd, size, offset, length, what):
    if offset < 0 or length < 0 or offset > size or length > size - offset:
        raise ElfError(f"{what} lies outside the file")
    chunks, done = [], 0
    while done < length:
        chunk = os.pread(fd, length - done, offset + done)
        if not chunk:
            raise ElfError(f"{what} is truncated")
        chunks.append(chunk)
        done += len(chunk)
    return b"".join(chunks)


def _names(table):
    """Return a lookup of the NUL-terminated name at an offset of a string table.

    The lookup gives None for an offset outside the table or after its last NUL, and
    cuts a name at MAX_NAME_BYTES.
    """
    last = table.rfind(b"\0")

    def name(offset):
        if not 0 <= offset <= last:
            return None
        end = table.find(b"\0", offset, offset + MAX_NAME_BYTES)
        return table[offset : end if end >= 0 else offset + MAX_NAME_BYTES]

    return name


def _program_headers(fd, size, order, bits, phoff, phentsize, phnum):
    entry = order + ("IIQQQQQQ" if bits == 64 else "IIIIIIII")
    entry_size = struct.calcsize(entry)
    if not phnum:
        raise ElfError("the file has no program headers")
    if phentsize != entry_size:
        raise ElfError("program header entries have an unexpected size")
    if phnum * entry_size > MAX_PROGRAM_HEADER_BYTES:
        raise ElfError("the program header table is larger than the Linux loader accepts")
    rows = []
    table = _read(fd, size, phoff, phnum * entry_size, "program header table")
    for values in struct.iter_unpack(entry, table):
        if bits == 64:
            p_type, flags, offset, vaddr, _, filesz, memsz, _ = values
        else:
            p_type, offset, vaddr, _, filesz, memsz, flags, _ = values
        rows.append((p_type, flags, offset, vaddr, filesz, memsz))
    return rows


@dataclass
class Sections:
    """What the checks read from a section header table, which stays small for any count."""

    names: set = field(default_factory=set)
    code: bool = False
    code_in_file: bool = False
    # (offset, size) of the first .comment and .rodata that have bytes in the file.
    comment: tuple | None = None
    rodata: tuple | None = None
    # (offset, size, entsize) of the first dynamic symbol table, and (offset, size) of the
    # string table it links to, or None when that link is not a section with file bytes.
    dynsym: tuple | None = None
    dynstr: tuple | None = None


def _section_headers(fd, size, order, bits, shoff, shentsize, shnum, shstrndx):
    """Return a Sections summary, or None without a table.

    Section headers do not matter to the loader, so a malformed table raises ElfError
    for the caller to record as a reason the symbol checks could not run.
    """
    if not shoff:
        return None
    entry = order + ("IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII")
    entry_size = struct.calcsize(entry)
    if shentsize != entry_size:
        raise ElfError("section header entries have an unexpected size")
    first = struct.unpack(entry, _read(fd, size, shoff, entry_size, "section header table"))
    # Extended numbering keeps large counts in the first entry.
    count = shnum or first[5]
    if shstrndx == SHN_XINDEX:
        shstrndx = first[6]
    if not count:
        return None
    if count * entry_size > MAX_TABLE_BYTES:
        raise ElfError("the section header table is larger than 64 MiB")
    table = _read(fd, size, shoff, count * entry_size, "section header table")

    def placement(index):
        """Return the (type, offset, size) of one section."""
        values = struct.unpack_from(entry, table, index * entry_size)
        return values[1], values[4], values[5]

    names = b""
    if 0 < shstrndx < count:
        kind, offset, length = placement(shstrndx)
        if kind != SHT_NOBITS:
            names = _read(fd, size, offset, min(length, MAX_TABLE_BYTES), "section name table")
    name_at, summary = _names(names), Sections()
    for name, kind, flags, _, offset, length, link, _, _, entsize in struct.iter_unpack(entry, table):
        if flags & SHF_EXECINSTR:
            summary.code = True
            summary.code_in_file = summary.code_in_file or kind != SHT_NOBITS
        if kind == SHT_DYNSYM and summary.dynsym is None:
            summary.dynsym = (offset, length, entsize)
            if 0 < link < count and placement(link)[0] != SHT_NOBITS:
                summary.dynstr = placement(link)[1:]
        text = name_at(name)
        if text not in NAMED_SECTIONS:
            continue
        summary.names.add(text.decode())
        if kind != SHT_NOBITS:
            if text == b".comment" and summary.comment is None:
                summary.comment = (offset, length)
            elif text == b".rodata" and summary.rodata is None:
                summary.rodata = (offset, length)
    return summary


def _dynamic_entries(fd, size, order, bits, offset, filesz):
    entry = order + ("QQ" if bits == 64 else "II")
    entry_size = struct.calcsize(entry)
    if not filesz:
        raise ElfError("the dynamic segment is empty")
    if filesz > MAX_DYNAMIC_BYTES:
        raise ElfError("the dynamic segment is larger than 1 MiB")
    data = _read(fd, size, offset, filesz - filesz % entry_size, "dynamic segment")
    for tag, value in struct.iter_unpack(entry, data):
        if tag == DT_NULL:
            return
        yield tag, value


def _needed(fd, size, loads, strtab, strsz, offsets):
    """Resolve DT_NEEDED names through the loadable segment that holds DT_STRTAB, or return None."""
    if not offsets:
        return []
    if strtab is None or not strsz or strsz > MAX_TABLE_BYTES:
        return None
    for offset, vaddr, filesz in loads:
        if vaddr <= strtab and strtab + strsz <= vaddr + filesz:
            table = _read(fd, size, offset + strtab - vaddr, strsz, "dynamic string table")
            names = map(_names(table), offsets)
            return [name.decode("ascii", "replace") for name in names if name is not None]
    return None


def _holds(fd, size, offset, length, needles):
    """Return whether the first 64 MiB of a file range hold every needle, reading 1 MiB at a time."""
    end, step, tail = min(offset + min(length, MAX_TABLE_BYTES), size), 1_048_576, b""
    missing, overlap = set(needles), max(map(len, needles)) - 1
    for start in range(offset, end, step):
        chunk = tail + os.pread(fd, min(step, end - start), start)
        missing = {needle for needle in missing if needle not in chunk}
        if not missing:
            return True
        tail = chunk[-overlap:]
    return False


def _symbols(fd, size, order, bits, facts, symtab, strtab):
    """Record the stack protector and FORTIFY facts of the dynamic symbol table.

    symtab is its (offset, size, entsize) and strtab the (offset, size) of its names.
    """
    entry = order + ("IBBHQQ" if bits == 64 else "IIIBBH")
    entry_size = struct.calcsize(entry)
    (offset, length, entsize), (names_offset, names_length) = symtab, strtab
    if entsize not in (0, entry_size):
        facts.unchecked = "unexpected dynamic symbol size"
        return
    if length > MAX_TABLE_BYTES or names_length > MAX_TABLE_BYTES:
        facts.unchecked = "dynamic symbol table larger than 64 MiB"
        return
    data = _read(fd, size, offset, length - length % entry_size, "dynamic symbol table")
    name_at = _names(_read(fd, size, names_offset, names_length, "dynamic string table"))
    facts.symbol_checks = True
    for values in struct.iter_unpack(entry, data):
        if bits == 64:
            name, info, _, shndx, _, _ = values
        else:
            name, _, _, info, _, shndx = values
        text = name_at(name)
        if not text:
            continue
        if text in CANARY_SYMBOLS:
            facts.canary = True
        elif text.startswith(b"__") and text.endswith(b"_chk") and len(text) > 6:
            facts.checked_calls += 1
        if shndx != SHN_UNDEF or info >> 4 not in (STB_GLOBAL, STB_WEAK):
            continue
        if text in FORTIFIABLE:
            facts.fortifiable.add(text.decode())
        if info >> 4 == STB_GLOBAL and info & 0xF in (STT_NOTYPE, STT_FUNC, STT_GNU_IFUNC):
            facts.imported_functions += 1


def read_elf(fd, size):
    """Return the hardening facts of an ELF executable or shared library.

    Returns None for files that are not ELF, and for relocatable objects, core files
    and other ELF types that are never loaded as programs or libraries.
    """
    ident = _read(fd, size, 0, min(size, 16), "ELF identification")
    if ident[:4] != ELF_MAGIC:
        return None
    if len(ident) < 16:
        raise ElfError("the ELF header is truncated")
    if ident[4] not in (1, 2) or ident[5] not in (1, 2):
        raise ElfError("unknown ELF class or byte order")
    bits = 64 if ident[4] == 2 else 32
    order = ">" if ident[5] == 2 else "<"
    header = order + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH")
    if size < 16 + struct.calcsize(header):
        raise ElfError("the ELF header is truncated")
    values = struct.unpack(header, _read(fd, size, 16, struct.calcsize(header), "ELF header"))
    e_type, machine, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx = values
    if e_type not in (ET_EXEC, ET_DYN):
        return None
    facts = ElfFacts(bits, order == ">", machine, e_type)
    segments = _program_headers(fd, size, order, bits, phoff, phentsize, phnum)
    try:
        sections = _section_headers(fd, size, order, bits, shoff, shentsize, shnum, shstrndx)
    except ElfError:
        sections, facts.unchecked = None, "unreadable section headers"
    else:
        if sections is None:
            facts.unchecked = "no section headers"
    if sections is not None:
        facts.sections = sections.names
        # objcopy --only-keep-debug keeps the headers but empties every section.
        if sections.code and not sections.code_in_file:
            facts.debug_only = True
            return facts
    dynamic, loads = None, []
    # When a header repeats, the kernel and the GNU loader use the last one.
    for index, (p_type, flags, offset, vaddr, filesz, memsz) in enumerate(segments):
        if p_type == PT_LOAD:
            loads.append((offset, vaddr, filesz))
            if flags & PF_W and flags & PF_X:
                facts.rwx_segments.append(index)
        elif p_type == PT_INTERP:
            facts.interpreter = True
        elif p_type == PT_GNU_STACK:
            facts.gnu_stack = flags
        elif p_type == PT_GNU_RELRO:
            facts.gnu_relro = memsz > 0
        elif p_type == PT_DYNAMIC:
            dynamic = (offset, filesz)
    if dynamic is not None:
        facts.dynamic = True
        tags, needed = {}, []
        for tag, value in _dynamic_entries(fd, size, order, bits, *dynamic):
            if tag == DT_NEEDED:
                needed.append(value)
            else:
                tags[tag] = value
        flags, flags_1 = tags.get(DT_FLAGS, 0), tags.get(DT_FLAGS_1, 0)
        facts.bind_now = DT_BIND_NOW in tags or bool(flags & DF_BIND_NOW) or bool(flags_1 & DF_1_NOW)
        facts.pie_flag = bool(flags_1 & DF_1_PIE)
        facts.plt_relocations = DT_JMPREL in tags and tags.get(DT_PLTRELSZ, 0) > 0
        try:
            facts.needed = _needed(fd, size, loads, tags.get(DT_STRTAB), tags.get(DT_STRSZ), needed)
        except ElfError:
            facts.needed = None
    else:
        facts.needed = []
    if facts.sections is not None:
        if facts.sections & GO_SECTIONS:
            facts.toolchain = "go"
        elif sections.comment is not None:
            offset, length = sections.comment
            try:
                text = _read(fd, size, offset, min(length, MAX_COMMENT_BYTES), ".comment section")
            except ElfError:
                text = b""
            if b"rustc version" in text:
                facts.toolchain = "rust"
    if facts.toolchain:
        # Go and Rust do not use the C stack protector or FORTIFY_SOURCE.
        facts.unchecked = None
        return facts
    if sections is None:
        return facts
    if sections.dynsym is not None:
        if sections.dynstr is None:
            facts.unchecked = "unreadable dynamic symbol table"
            return facts
        try:
            _symbols(fd, size, order, bits, facts, sections.dynsym, sections.dynstr)
        except ElfError:
            facts.unchecked = "unreadable dynamic symbol table"
            return facts
    if facts.unchecked is None and not facts.imported_functions:
        facts.symbol_checks = False
        if facts.executable:
            dynamic_program = facts.interpreter or facts.needed
            facts.unchecked = "no imported functions" if dynamic_program else "statically linked"
    # Distribution packages often strip .comment. Before reporting a C runtime gap, look
    # for text that every Rust standard library holds.
    rodata = sections.rodata
    if _symbol_gaps(facts) and rodata is not None and _holds(fd, size, *rodata, RUST_MARKERS):
        facts.toolchain, facts.symbol_checks = "rust", False
    return facts


def inspect_file(path, dir_fd=None):
    """Open path without following a link or blocking and return its ElfFacts or None.

    With dir_fd, path is a name in that open directory.
    """
    fd = os.open(path, FILE_FLAGS, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        return read_elf(fd, info.st_size)
    finally:
        os.close(fd)


def _flags_text(flags):
    """Segment flags as readelf prints them, for example RWE."""
    return "".join(letter for letter, bit in (("R", PF_R), ("W", PF_W), ("E", PF_X)) if flags & bit)


def hardening_gaps(facts):
    """Return (rule, facts) pairs for the protections the file lacks."""
    gaps = []
    if facts.elf_type == ET_EXEC:
        gaps.append(("no-pie", {}))
    if facts.gnu_stack is None:
        if facts.machine not in NONEXEC_STACK_MACHINES:
            gaps.append(("executable-stack", {"gnu_stack": "missing"}))
    elif facts.gnu_stack & PF_X:
        gaps.append(("executable-stack", {"gnu_stack": _flags_text(facts.gnu_stack)}))
    if facts.rwx_segments:
        gaps.append(("writable-executable-segment", {"rwx_load_segments": list(facts.rwx_segments)}))
    if not facts.gnu_relro:
        # A static Go program has no global offset table for RELRO to protect.
        if facts.dynamic or facts.toolchain != "go":
            gaps.append(("no-relro", {"gnu_relro": False, "dynamic_section": facts.dynamic}))
    elif facts.plt_relocations and not facts.bind_now:
        gaps.append(("partial-relro", {"gnu_relro": True, "bind_now": False, "plt_relocations": True}))
    return gaps + _symbol_gaps(facts)


def _symbol_gaps(facts):
    """Return the stack protector and FORTIFY gaps that the dynamic symbols show."""
    gaps = []
    if not facts.symbol_checks:
        return gaps
    if not facts.canary:
        gaps.append(("no-stack-protector", {"imported_functions": facts.imported_functions}))
    if facts.glibc and facts.fortifiable and not facts.checked_calls:
        names = sorted(facts.fortifiable)
        details = {
            "fortifiable_imports": names[:MAX_LISTED_NAMES],
            "fortifiable_import_count": len(names),
            "checked_imports": 0,
        }
        gaps.append(("no-fortify", details))
    return gaps


def _join(folder, name):
    return f"{folder}/{name}" if folder else name


def _listing(fd, folder, errors):
    """Return the sorted names of the regular files and of the subdirectories of an open directory."""
    files, folders = [], []
    try:
        with os.scandir(fd) as entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        files.append(entry.name)
                    elif entry.is_dir(follow_symlinks=False) and entry.name not in IGNORE_DIRS:
                        folders.append(entry.name)
                except OSError as error:
                    name = display_path(_join(folder, entry.name))
                    errors.append(f"Cannot read {name}: {type(error).__name__}.")
    except OSError as error:
        errors.append(f"Cannot read directory {display_path(folder or '.')}: {type(error).__name__}.")
    return sorted(files), sorted(folders)


def binary_files(root, errors):
    """Yield (relative path, directory descriptor, name) for each regular file under root.

    Every directory is opened through its parent's descriptor without following a link,
    so a folder swapped for a link during the scan cannot lead outside root. Files come
    in name order, the files of a directory before its subdirectories.
    """
    stack = []
    try:
        stack.append([os.open(root, DIRECTORY_FLAGS), "", None])
    except OSError as error:
        errors.append(f"Cannot read directory .: {type(error).__name__}.")
        return
    try:
        while stack:
            fd, folder, folders = frame = stack[-1]
            if folders is None:
                files, names = _listing(fd, folder, errors)
                frame[2] = iter(names)
                for name in files:
                    yield _join(folder, name), fd, name
                continue
            name = next(folders, None)
            if name is None:
                stack.pop()
                os.close(fd)
                continue
            try:
                child = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
            except OSError as error:
                shown = display_path(_join(folder, name))
                errors.append(f"Cannot read directory {shown}: {type(error).__name__}.")
                continue
            stack.append([child, _join(folder, name), None])
    finally:
        for fd, _, _ in stack:
            os.close(fd)


def binary_finding(relative, facts, rule, details):
    title, severity, explanation, remediation, check = RULES[rule]
    return finding(
        "binary." + rule,
        title,
        location("SAST", file_path=relative, line=None, pattern_id=rule),
        severity=severity,
        confidence="suspected",
        category="A05:2021",
        name="Security Misconfiguration",
        description=explanation
        + " Read from the ELF headers without running the file. Missing hardening makes other bugs "
        "easier to exploit but is not a vulnerability on its own.",
        remediation=remediation,
        reproduction_steps=[
            f"Inspect {relative} without running it: {check}.",
            "Confirm how the file is built and shipped, then rebuild with the flags in the remediation.",
        ],
        evidence={
            "observations": [explanation, "Only ELF headers and tables were read. No code was run."],
            "verification": {
                "method": "elf-inspection",
                "pattern_id": rule,
                "elf_class": f"ELF{facts.bits}",
                "byte_order": "big-endian" if facts.big_endian else "little-endian",
                "machine": MACHINES.get(facts.machine, f"machine {facts.machine}"),
                "elf_type": ELF_TYPES[facts.elf_type],
                **details,
                "executed": False,
            },
        },
    )


def run_binary_scan(path, repository, *, max_files=10_000):
    """Check one ELF file, or the regular files under a directory, for missing hardening.

    Symbolic links are never followed. Files that are not ELF executables or shared
    libraries are skipped.
    """
    supplied = Path(path).expanduser()
    if supplied.is_symlink() or not supplied.exists() or not (supplied.is_file() or supplied.is_dir()):
        raise ValueError("Binary path must be an explicit existing regular file or directory, not a symlink")
    if not 1 <= max_files <= 100_000:
        raise ValueError("Invalid binary scan bounds")
    root = supplied.resolve()
    errors, limitations, examined, analyzed = [], [], 0, 0
    if root.is_dir():
        files = binary_files(root, errors)
    else:
        fd = os.open(root, FILE_FLAGS)
        try:
            magic = os.pread(fd, 4, 0) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
        finally:
            os.close(fd)
        if magic != ELF_MAGIC:
            raise ValueError("Binary files must be ELF executables or shared libraries")
        files = [(root.name, None, root)]
    scan_id = repository.start_scan(display_path(str(supplied)), "SAST")
    try:
        for relative, dir_fd, name in files:
            if examined >= max_files:
                limitations.append("Binary file count limit reached.")
                break
            examined += 1
            relative = display_path(relative)
            try:
                facts = inspect_file(name, dir_fd)
            except ElfError as exc:
                errors.append(f"Cannot analyze {relative}: {exc}.")
                continue
            except OSError as exc:
                errors.append(f"Cannot read {relative}: {type(exc).__name__}.")
                continue
            if facts is None or facts.debug_only:
                continue
            for rule, details in hardening_gaps(facts):
                repository.add_finding(scan_id, binary_finding(relative, facts, rule, details))
            if facts.unchecked:
                limitations.append(f"Stack protector and FORTIFY not checked, {facts.unchecked}: {relative}")
            analyzed += 1
        if not analyzed and not errors:
            limitations.append("No ELF executables or shared libraries were analyzed.")
    except KeyboardInterrupt:
        errors.append("Binary scan interrupted by operator.")
    except OSError as exc:
        errors.append(f"Binary traversal failed: {type(exc).__name__}")
    except Exception as exc:
        errors.append(f"Binary scan stopped by an unexpected {type(exc).__name__}.")
    finally:
        status = (
            ("partial" if analyzed else "failed") if errors else ("partial" if limitations else "completed")
        )
        repository.finish_scan(scan_id, status, errors=errors, limitations=limitations)
    return scan_id
