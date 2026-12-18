"""ELF hardening checks of `appsec binary-scan` (unreleased)."""

import json
import os
import shutil
import struct
import subprocess
import threading
import tracemalloc

import pytest

from appsec import binary, cli, walk
from appsec.binary import (
    FORTIFIABLE,
    MAX_SEARCH_PATH_BYTES,
    MAX_TABLE_BYTES,
    hardening_gaps,
    inspect_file,
    run_binary_scan,
    working_directory_entries,
)
from appsec.dashboard import create_app
from appsec.models import finding, location, normalize_finding
from appsec.repository import Repository
from tests.elf_files import (
    HARDENED_DYNAMIC,
    build_elf,
    patch,
    patch_section,
    patch_segment,
    read_field,
    read_section,
    section_index,
    segment_flags,
)

VARIANTS = [(64, False), (64, True), (32, False), (32, True)]
VARIANT_IDS = ["elf64-lsb", "elf64-msb", "elf32-lsb", "elf32-msb"]
PLT = (("JMPREL", 0x1000), ("PLTRELSZ", 24))
CALLS = (("__libc_start_main", "UND"), ("__stack_chk_fail", "UND"))
NO_PIE = dict(elf_type=2, dynamic=PLT + (("FLAGS", 0x8),))
GAPS = {
    "no-pie": ("no-pie", NO_PIE),
    "executable-stack": ("executable-stack", dict(segments=(("GNU_STACK", "RWE"), ("GNU_RELRO", "R")))),
    "missing-stack": ("executable-stack", dict(segments=(("GNU_RELRO", "R"),))),
    "writable-executable-segment": (
        "writable-executable-segment",
        dict(segments=(("GNU_STACK", "RW"), ("GNU_RELRO", "R"), ("LOAD", "RWE"))),
    ),
    "no-relro": ("no-relro", dict(segments=(("GNU_STACK", "RW"),))),
    "partial-relro": ("partial-relro", dict(dynamic=PLT + (("FLAGS_1", 0x08000000),))),
    "no-stack-protector": (
        "no-stack-protector",
        dict(symbols=(("__libc_start_main", "UND"), ("__memcpy_chk", "UND"))),
    ),
    "no-fortify": ("no-fortify", dict(symbols=CALLS + (("strcpy", "UND"),))),
    "text-relocations": ("text-relocations", dict(dynamic=HARDENED_DYNAMIC + (("TEXTREL", 0),))),
    "relative-library-path": (
        "relative-library-path",
        dict(dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib:/opt/app/lib"),)),
    ),
}


def gaps(tmp_path, data, name="file"):
    path = tmp_path / name
    path.write_bytes(bytes(data))
    facts = inspect_file(path)
    return facts, {rule for rule, _ in hardening_gaps(facts)}


def details(facts, rule):
    return dict(hardening_gaps(facts))[rule]


def scan(tmp_path, target, **kwargs):
    with Repository(tmp_path / "db" / "store.db") as repository:
        scan_id = run_binary_scan(target, repository, **kwargs)
        return repository.get_scan(scan_id), repository.list_findings(scan_id)


def write(directory, name, data):
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(data))
    return path


@pytest.mark.parametrize(("bits", "big"), VARIANTS, ids=VARIANT_IDS)
def test_hardened_program_has_no_gaps(tmp_path, bits, big):
    facts, found = gaps(tmp_path, build_elf(bits=bits, big=big))
    assert found == set()
    assert (facts.bits, facts.big_endian, facts.needed) == (bits, big, ["libc.so.6"])
    assert facts.canary and facts.checked_calls == 1 and facts.imported_functions == 4
    assert facts.fortifiable == {"memcpy"} and facts.unchecked is None


@pytest.mark.parametrize(("bits", "big"), VARIANTS, ids=VARIANT_IDS)
@pytest.mark.parametrize("case", GAPS)
def test_each_rule_reports_only_its_own_gap(tmp_path, case, bits, big):
    rule, changes = GAPS[case]
    assert gaps(tmp_path, build_elf(bits=bits, big=big, **changes))[1] == {rule}


def test_immediate_binding_has_three_spellings_and_needs_plt_relocations(tmp_path):
    for flag in (("BIND_NOW", 0), ("FLAGS", 0x8), ("FLAGS_1", 0x1)):
        assert gaps(tmp_path, build_elf(dynamic=PLT + (flag,)))[1] == set()
    assert gaps(tmp_path, build_elf(dynamic=PLT))[1] == {"partial-relro"}
    assert gaps(tmp_path, build_elf(dynamic=(("JMPREL", 0x1000), ("PLTRELSZ", 0))))[1] == set()
    assert gaps(tmp_path, build_elf(dynamic=(("PLTRELSZ", 24),)))[1] == set()
    # A later entry replaces an earlier one, as in the GNU loader.
    assert gaps(tmp_path, build_elf(dynamic=PLT + (("FLAGS", 0x8), ("FLAGS", 0))))[1] == {"partial-relro"}
    facts, found = gaps(tmp_path, build_elf(dynamic=PLT, segments=(("GNU_STACK", "RW"),)))
    assert found == {"no-relro"} and details(facts, "no-relro") == {"gnu_relro": False, "dynamic_section": True}


def test_repeated_headers_follow_the_loader(tmp_path):
    def stacks(*flags):
        return tuple(("GNU_STACK", text) for text in flags) + (("GNU_RELRO", "R"),)

    assert gaps(tmp_path, build_elf(segments=stacks("RWE", "RW")))[1] == set()
    facts, found = gaps(tmp_path, build_elf(segments=stacks("RW", "RWE")))
    assert found == {"executable-stack"} and details(facts, "executable-stack") == {"gnu_stack": "RWE"}
    # RELRO over zero bytes protects nothing.
    empty = (("GNU_STACK", "RW"), ("GNU_RELRO", "R", 0))
    assert gaps(tmp_path, build_elf(segments=empty))[1] == {"no-relro"}
    facts, found = gaps(tmp_path, build_elf(segments=GAPS["writable-executable-segment"][1]["segments"]))
    assert details(facts, "writable-executable-segment") == {"rwx_load_segments": [3]}


def test_missing_stack_header_is_executable_where_glibc_defaults_to_it(tmp_path):
    unmarked = (("GNU_RELRO", "R"),)
    facts, found = gaps(tmp_path, build_elf(segments=unmarked))
    assert found == {"executable-stack"} and details(facts, "executable-stack") == {"gnu_stack": "missing"}
    # x86, MIPS, 32-bit PowerPC, s390, 32-bit Arm and SPARC default to an executable stack.
    for machine in (3, 8, 20, 22, 40, 43):
        assert gaps(tmp_path, build_elf(segments=unmarked, machine=machine))[1] == {"executable-stack"}
    # PowerPC64, AArch64, RISC-V and LoongArch do not.
    for machine in (21, 183, 243, 258):
        assert gaps(tmp_path, build_elf(segments=unmarked, machine=machine))[1] == set()
    marked = (("GNU_STACK", "RWE"), ("GNU_RELRO", "R"))
    assert gaps(tmp_path, build_elf(segments=marked, machine=183))[1] == {"executable-stack"}


def test_static_pie_and_musl_without_immediate_binding_have_partial_relro(tmp_path):
    # They bind every function at startup, but only -z now moves .got.plt into RELRO.
    static_pie = build_elf(interpreter=False, needed=(), dynamic=PLT + (("FLAGS_1", 0x08000000),), symbols=())
    facts, found = gaps(tmp_path, static_pie)
    assert found == {"partial-relro"} and facts.unchecked == "statically linked"
    record, findings = scan(tmp_path, write(tmp_path / "bin", "tool", static_pie))
    assert [f["check_id"] for f in findings] == ["binary.partial-relro"] and record["status"] == "partial"
    assert record["limitations"] == ["Stack protector and FORTIFY not checked, statically linked: tool"]
    bound = build_elf(interpreter=False, needed=(), dynamic=PLT + (("FLAGS_1", 0x08000001),), symbols=())
    assert gaps(tmp_path, bound)[1] == set()
    unprotected = CALLS + (("strcpy", "UND"),)
    # FORTIFY_SOURCE is a glibc feature.
    musl = build_elf(needed=("libc.musl-x86_64.so.1",), dynamic=PLT, symbols=unprotected)
    assert gaps(tmp_path, musl)[1] == {"partial-relro"}
    glibc = build_elf(needed=("libc.so.6",), dynamic=PLT, symbols=unprotected)
    assert gaps(tmp_path, glibc)[1] == {"partial-relro", "no-fortify"}


def test_go_and_rust_programs_skip_the_c_runtime_checks(tmp_path):
    static = dict(elf_type=2, interpreter=False, dynamic=None, needed=(), symbols=None)
    go = build_elf(segments=(("GNU_STACK", "RW"),), sections=(".go.buildinfo",), **static)
    facts, found = gaps(tmp_path, go)
    assert found == {"no-pie"} and facts.toolchain == "go" and facts.unchecked is None
    facts, found = gaps(tmp_path, build_elf(segments=(("GNU_STACK", "RW"),), **static))
    assert found == {"no-pie", "no-relro"} and facts.unchecked == "statically linked"
    # A Go program linked against the C library still needs RELRO.
    cgo = build_elf(segments=(("GNU_STACK", "RW"),), sections=(".note.go.buildid",), symbols=(("strcpy", "UND"),))
    assert gaps(tmp_path, cgo)[1] == {"no-relro"}
    calls = (("__libc_start_main", "UND"), ("memcpy", "UND"))
    rust = build_elf(symbols=calls, comment=b"GCC: (GNU) 9.5.0\0rustc version 1.86.0 (05f9846f8 2025-03-31)\0")
    facts, found = gaps(tmp_path, rust)
    assert found == set() and facts.toolchain == "rust"
    c = build_elf(symbols=calls, comment=b"GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0\0")
    assert gaps(tmp_path, c)[1] == {"no-stack-protector", "no-fortify"}


def test_stripped_rust_programs_are_found_by_their_standard_library_text(tmp_path, monkeypatch):
    calls = (("__libc_start_main", "UND"), ("memcpy", "UND"))
    # Distribution packages strip .comment. The Rust standard library reads RUST_BACKTRACE
    # and names its own source files in panic locations.
    path = b"/rustc/17067e9ac6d7e98f18d4a2b3ef4fc7e3de1df1f8/library/std/src/panicking.rs"
    marker = b"\0called `Option::unwrap()`\0RUST_BACKTRACE\0" + path + b"\0"
    facts, found = gaps(tmp_path, build_elf(symbols=calls, rodata=marker))
    assert found == set() and facts.toolchain == "rust" and not facts.symbol_checks
    # A C program that only reads the variable is still a C program.
    for text in (b"RUST_BACKTRACE\0", path, b"RUST_BACKTRAC\0" + path):
        facts, found = gaps(tmp_path, build_elf(symbols=calls, rodata=text))
        assert found == {"no-stack-protector", "no-fortify"} and facts.toolchain is None
    # The section is read in 1 MiB steps, so text may cross a step or lie in a later one.
    crossing = b"x" * (1_048_576 - 5) + b"RUST_BACKTRACE" + b"x" * 1_048_576 + path
    assert gaps(tmp_path, build_elf(symbols=calls, rodata=crossing))[1] == set()
    beyond = build_elf(symbols=calls, rodata=marker)
    patch_section(beyond, section_index(beyond, ".rodata"), "sh_offset", 1 << 30)
    assert gaps(tmp_path, beyond)[1] == {"no-stack-protector", "no-fortify"}
    # A huge section size is cut to the end of the file.
    huge = build_elf(symbols=calls, rodata=b"x" * 64)
    patch_section(huge, section_index(huge, ".rodata"), "sh_size", 1 << 62)
    reads, pread = [], os.pread

    def counted(fd, length, offset):
        reads.append(length)
        assert len(reads) < 100, "unbounded read loop"
        return pread(fd, length, offset)

    monkeypatch.setattr(binary.os, "pread", counted)
    assert gaps(tmp_path, huge)[1] == {"no-stack-protector", "no-fortify"}
    monkeypatch.undo()

    def unexpected(*_):
        raise AssertionError("read .rodata without a symbol gap to confirm")

    # A file without symbol gaps is not searched.
    monkeypatch.setattr(binary, "_holds", unexpected)
    assert gaps(tmp_path, build_elf(rodata=marker))[1] == set()


def test_fortify_needs_glibc_and_plain_imports_without_checked_ones(tmp_path):
    plain = CALLS + (("strcpy", "UND"), ("printf", "UND", "WEAK"))
    facts, found = gaps(tmp_path, build_elf(symbols=plain))
    assert found == {"no-fortify"}
    assert details(facts, "no-fortify") == {
        "fortifiable_imports": ["printf", "strcpy"],
        "fortifiable_import_count": 2,
        "checked_imports": 0,
    }
    assert gaps(tmp_path, build_elf(symbols=plain, needed=("libm.so.6",)))[1] == set()
    assert gaps(tmp_path, build_elf(symbols=plain + (("__printf_chk", "UND"),)))[1] == set()
    # glibc 2.40 added checked functions after the list was taken. Any __*_chk counts.
    assert gaps(tmp_path, build_elf(symbols=plain + (("__inet_pton_chk", "UND"),)))[1] == set()
    assert gaps(tmp_path, build_elf(symbols=CALLS + (("strcpy", "DEF"),)))[1] == set()
    assert gaps(tmp_path, build_elf(symbols=CALLS + (("strcpy", "UND", "LOCAL"),)))[1] == set()
    every = CALLS + tuple((name.decode(), "UND") for name in sorted(FORTIFIABLE))
    facts, found = gaps(tmp_path, build_elf(symbols=every))
    listed = details(facts, "no-fortify")
    assert len(FORTIFIABLE) == listed["fortifiable_import_count"] == 82
    assert listed["fortifiable_imports"] == sorted(name.decode() for name in FORTIFIABLE)[:12]


def test_stack_protector_markers_and_files_that_import_nothing(tmp_path):
    calls = (("__libc_start_main", "UND"), ("__memcpy_chk", "UND"))
    guard = ("__stack_chk_guard", "UND", "GLOBAL", "OBJECT")
    assert gaps(tmp_path, build_elf(symbols=calls + (guard,)))[1] == set()
    assert gaps(tmp_path, build_elf(symbols=calls + (("__stack_chk_fail", "DEF"),)))[1] == set()
    facts, found = gaps(tmp_path, build_elf(symbols=calls))
    assert found == {"no-stack-protector"} and details(facts, "no-stack-protector") == {"imported_functions": 2}
    # Weak references and data imports are not calls into another library.
    weak = (("__cxa_finalize", "UND", "WEAK"), ("environ", "UND", "GLOBAL", "OBJECT"))
    library = build_elf(interpreter=False, dynamic=(("FLAGS", 0x8),), symbols=weak)
    facts, found = gaps(tmp_path, library)
    assert found == set() and facts.unchecked is None and not facts.symbol_checks
    facts, _ = gaps(tmp_path, build_elf(dynamic=(("FLAGS", 0x8),), symbols=weak))
    assert facts.unchecked == "no imported functions"


def test_separate_debug_files_and_other_elf_types_are_skipped(tmp_path):
    files = tmp_path / "bin"
    # objcopy --only-keep-debug keeps the program headers but empties the sections.
    write(files, "app.debug", build_elf(elf_type=2, text_nobits=True, empty_dynamic=True))
    write(files, "object.o", build_elf(elf_type=1))
    write(files, "core", build_elf(elf_type=4))
    write(files, "notes.txt", b"plain text")
    write(files, "short", b"\x7fEL")
    write(files, "empty", b"")
    record, findings = scan(tmp_path, files)
    assert findings == [] and record["errors"] == []
    assert record["status"] == "partial"
    assert record["limitations"] == ["No ELF executables or shared libraries were analyzed."]
    facts, _ = gaps(tmp_path, build_elf(text_nobits=True, empty_dynamic=True))
    assert facts.debug_only
    # A program with one empty code section after .text is still a program.
    mixed = build_elf(sections=(".fini",))
    fini = section_index(mixed, ".fini")
    patch_section(patch_section(mixed, fini, "sh_type", 8), fini, "sh_flags", 0x6)
    facts, found = gaps(tmp_path, mixed)
    assert not facts.debug_only and found == set()


def test_malformed_files_are_errors_with_fixed_reasons(tmp_path):
    files = tmp_path / "bin"
    write(files, "good", build_elf())
    bad_class, bad_order = build_elf(), build_elf()
    bad_class[4], bad_order[5] = 3, 0
    cases = {
        "a-truncated": (build_elf()[:40], "the ELF header is truncated"),
        "b-class": (bad_class, "unknown ELF class or byte order"),
        "b-order": (bad_order, "unknown ELF class or byte order"),
        "c-entry-size": (patch(build_elf(), "e_phentsize", 40), "program header entries have an unexpected size"),
        "d-outside": (patch(build_elf(), "e_phoff", 1 << 40), "program header table lies outside the file"),
        "e-too-many": (
            patch(build_elf(), "e_phnum", 1171),
            "the program header table is larger than the Linux loader accepts",
        ),
        "f-none": (patch(build_elf(), "e_phnum", 0), "the file has no program headers"),
        "g-dynamic-outside": (
            patch_segment(build_elf(), "DYNAMIC", "p_offset", 1 << 30),
            "dynamic segment lies outside the file",
        ),
        "h-dynamic-empty": (build_elf(empty_dynamic=True), "the dynamic segment is empty"),
        "i-dynamic-large": (
            patch_segment(build_elf(), "DYNAMIC", "p_filesz", 2 << 20),
            "the dynamic segment is larger than 1 MiB",
        ),
    }
    for name, (data, _) in cases.items():
        write(files, name, data)
    record, findings = scan(tmp_path, files)
    assert record["status"] == "partial" and findings == []
    assert record["errors"] == [f"Cannot analyze {name}: {reason}." for name, (_, reason) in cases.items()]
    (files / "good").unlink()
    record, _ = scan(tmp_path, files)
    assert record["status"] == "failed"


@pytest.mark.parametrize(("bits", "big"), VARIANTS, ids=VARIANT_IDS)
def test_damaged_section_headers_only_disable_the_symbol_checks(tmp_path, bits, big):
    def program():
        return build_elf(bits=bits, big=big, **NO_PIE)

    def unchecked(data):
        facts, found = gaps(tmp_path, data)
        assert found == {"no-pie"} and not facts.symbol_checks
        return facts.unchecked

    assert unchecked(build_elf(bits=bits, big=big, section_headers=False, **NO_PIE)) == "no section headers"
    assert unchecked(patch(program(), "e_shoff", 1 << 30)) == "unreadable section headers"
    assert unchecked(patch(program(), "e_shentsize", 12)) == "unreadable section headers"
    # Extended numbering reads the count from the first entry.
    huge = patch_section(patch(program(), "e_shnum", 0), 0, "sh_size", MAX_TABLE_BYTES)
    assert unchecked(huge) == "unreadable section headers"
    dynsym = section_index(program(), ".dynsym")
    for field, value, reason in (
        ("sh_size", MAX_TABLE_BYTES + 24, "dynamic symbol table larger than 64 MiB"),
        ("sh_entsize", 7, "unexpected dynamic symbol size"),
        ("sh_offset", 1 << 30, "unreadable dynamic symbol table"),
        ("sh_link", 99, "unreadable dynamic symbol table"),
    ):
        assert unchecked(patch_section(program(), dynsym, field, value)) == reason
    # The names of the symbols must have bytes in the file.
    empty = patch_section(program(), section_index(program(), ".dynstr"), "sh_type", 8)
    assert unchecked(empty) == "unreadable dynamic symbol table"
    # A table over 64 MiB is refused before it is read, even where the file holds it.
    entry_size = 64 if bits == 64 else 40
    count = MAX_TABLE_BYTES // entry_size + 1
    sparse = tmp_path / "sparse"
    sparse.write_bytes(bytes(patch_section(patch(program(), "e_shnum", 0), 0, "sh_size", count)))
    os.truncate(sparse, read_field(program(), "e_shoff") + count * entry_size)
    assert inspect_file(sparse).unchecked == "unreadable section headers"


@pytest.mark.parametrize(("bits", "big"), VARIANTS, ids=VARIANT_IDS)
def test_extended_section_numbering_still_finds_section_names(tmp_path, bits, big):
    data = build_elf(bits=bits, big=big, segments=(("GNU_STACK", "RW"),), sections=(".go.buildinfo",))
    count, names = read_field(data, "e_shnum"), read_field(data, "e_shstrndx")
    patch_section(patch_section(data, 0, "sh_size", count), 0, "sh_link", names)
    patch(patch(data, "e_shnum", 0), "e_shstrndx", 0xFFFF)
    facts, found = gaps(tmp_path, data)
    assert facts.toolchain == "go" and found == {"no-relro"}
    # The dynamic symbol table and its string table are found through the same count.
    data = build_elf(bits=bits, big=big, symbols=CALLS)
    count, names = read_field(data, "e_shnum"), read_field(data, "e_shstrndx")
    patch_section(patch_section(data, 0, "sh_size", count), 0, "sh_link", names)
    patch(patch(data, "e_shnum", 0), "e_shstrndx", 0xFFFF)
    facts, found = gaps(tmp_path, data)
    assert found == set() and facts.symbol_checks and facts.canary and facts.imported_functions == 2
    assert read_section(data, 0, "sh_size") == count


def test_directory_walk_skips_links_fifos_and_third_party_folders(tmp_path):
    files, outside = tmp_path / "bin", tmp_path / "outside"
    program = build_elf(**NO_PIE)
    write(files, "app", program)
    write(files, "build/tool", program)
    for folder in (".git", "node_modules", "venv", ".venv", "__pycache__"):
        write(files, f"{folder}/hidden", program)
    write(outside, "linked", program)
    (files / "app-link").symlink_to(files / "app")
    (files / "linked-folder").symlink_to(outside, target_is_directory=True)
    os.mkfifo(files / "pipe")
    with pytest.raises(OSError):
        inspect_file(files / "app-link")
    # Opening a FIFO for reading waits for a writer unless the open does not block.
    result = []
    reader = threading.Thread(target=lambda: result.append(inspect_file(files / "pipe")), daemon=True)
    reader.start()
    reader.join(5)
    if reader.is_alive():
        os.close(os.open(files / "pipe", os.O_WRONLY | os.O_NONBLOCK))
    assert result == [None]
    descriptors = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
    record, findings = scan(tmp_path, files)
    assert record["status"] == "completed" and record["errors"] == record["limitations"] == []
    assert sorted(f["location"]["file_path"] for f in findings) == ["app", "build/tool"]
    assert record["scope"] == str(files) and record["scan_type"] == "SAST"
    record, findings = scan(tmp_path, files, max_files=1)
    assert record["status"] == "partial" and record["limitations"] == ["Binary file count limit reached."]
    assert [f["location"]["file_path"] for f in findings] == ["app"]
    # Folder descriptors are closed, also when the file limit ends the walk early.
    if descriptors is not None:
        assert len(os.listdir("/proc/self/fd")) == descriptors


def test_unreadable_directories_and_files_are_errors(tmp_path, monkeypatch):
    files = tmp_path / "bin"
    write(files, "app", build_elf(**NO_PIE))
    write(files, "locked", build_elf())
    write(files, "secret/tool", build_elf(**NO_PIE))
    write(files, "zebra/tool", build_elf(**NO_PIE))
    real_open = os.open

    def open_without_locked(path, flags, *args, **kwargs):
        if str(path) in ("locked", "secret"):
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(binary.os, "open", open_without_locked)
    record, findings = scan(tmp_path, files)
    assert record["status"] == "partial"
    assert [f["location"]["file_path"] for f in findings] == ["app", "zebra/tool"]
    assert record["errors"] == [
        "Cannot read locked: PermissionError.",
        "Cannot read directory secret: PermissionError.",
    ]
    monkeypatch.undo()

    def unlisted(fd):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(binary.os, "scandir", unlisted)
    record, findings = scan(tmp_path, files)
    assert record["status"] == "failed" and findings == []
    assert record["errors"] == ["Cannot read directory .: PermissionError."]


def test_folders_that_can_be_listed_but_not_entered_are_errors(tmp_path):
    probe = tmp_path / "probe"
    (probe / "inner").mkdir(parents=True)
    probe.chmod(0o644)
    try:
        os.stat(probe / "inner")
    except PermissionError:
        pass
    else:
        pytest.skip("this user can enter every folder")
    finally:
        probe.chmod(0o755)
    files = tmp_path / "bin"
    write(files, "app", build_elf(**NO_PIE))
    write(files, "listed/tool", build_elf(**NO_PIE))
    write(files, "listed/inner/tool", build_elf(**NO_PIE))
    write(files, "zebra/tool", build_elf(**NO_PIE))
    (files / "listed").chmod(0o644)
    try:
        record, findings = scan(tmp_path, files)
    finally:
        (files / "listed").chmod(0o755)
    assert record["status"] == "partial"
    assert [f["location"]["file_path"] for f in findings] == ["app", "zebra/tool"]
    assert record["errors"] == [
        "Cannot read listed/tool: PermissionError.",
        "Cannot read directory listed/inner: PermissionError.",
    ]


def test_a_folder_swapped_for_a_link_during_the_scan_is_not_followed(tmp_path, monkeypatch):
    files, outside = tmp_path / "bin", tmp_path / "outside"
    write(files, "sub/app", build_elf())
    write(outside, "app", build_elf(**NO_PIE))
    inspect = binary.inspect_file

    def swap_then_inspect(*args, **kwargs):
        if not (files / "sub").is_symlink():
            (files / "sub").rename(files / "moved")
            (files / "sub").symlink_to(outside, target_is_directory=True)
        return inspect(*args, **kwargs)

    monkeypatch.setattr(binary, "inspect_file", swap_then_inspect)
    record, findings = scan(tmp_path, files)
    assert (files / "sub").is_symlink() and findings == [] and record["status"] == "completed"
    monkeypatch.undo()
    # A swap between listing a folder and opening it fails the open.
    (files / "sub").unlink()
    (files / "moved").rename(files / "sub")
    real_open = os.open

    def swap_then_open(path, flags, *args, **kwargs):
        if path == "sub" and not (files / "sub").is_symlink():
            (files / "sub").rename(files / "moved")
            (files / "sub").symlink_to(outside, target_is_directory=True)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(binary.os, "open", swap_then_open)
    record, findings = scan(tmp_path, files)
    # Linux refuses a link with ENOTDIR when the open asks for a directory, others with ELOOP.
    [error] = record["errors"]
    assert findings == [] and error in [f"Cannot read directory sub: {name}." for name in ("NotADirectoryError", "OSError")]


def test_a_single_file_swapped_for_a_fifo_is_refused_without_waiting(tmp_path, monkeypatch):
    program = write(tmp_path / "bin", "tool", build_elf())
    real_open, refused = os.open, []

    def swap_then_open(path, flags, *args, **kwargs):
        if str(path) == str(program) and program.is_file():
            program.unlink()
            os.mkfifo(program)
        return real_open(path, flags, *args, **kwargs)

    def run():
        with pytest.raises(ValueError, match="must be ELF executables") as raised:
            scan(tmp_path, program)
        refused.append(raised.value)

    monkeypatch.setattr(binary.os, "open", swap_then_open)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(5)
    blocked = worker.is_alive()
    if blocked:
        os.close(real_open(program, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(5)
    assert not blocked and len(refused) == 1


def test_folders_too_deep_are_skipped_and_systems_without_pread_are_refused(tmp_path, monkeypatch):
    files = tmp_path / "bin"
    write(files, "a/app", build_elf(**NO_PIE))
    write(files, "a/b/c/tool", build_elf(**NO_PIE))
    monkeypatch.setattr(walk, "MAX_DEPTH", 2)
    record, findings = scan(tmp_path, files)
    assert [f["location"]["file_path"] for f in findings] == ["a/app"]
    assert record["status"] == "partial" and record["errors"] == []
    assert record["limitations"] == ["Skipped folders more than 2 levels deep, such as a/b/c."]
    # Windows has neither, and a binary scan there would walk folders by path.
    for missing in ("DESCRIPTORS", "pread"):
        with monkeypatch.context() as patch:
            if missing == "pread":
                patch.delattr(binary.os, "pread")
            else:
                patch.setattr(binary, "DESCRIPTORS", False)
            for target in (files, files / "a" / "app"):
                with pytest.raises(ValueError, match="need os.pread and folder descriptors"):
                    scan(tmp_path, target)
    with Repository(tmp_path / "db" / "store.db") as repository:
        assert len(repository.list_scans()) == 1


def test_file_names_that_are_not_utf8_are_stored_escaped(tmp_path):
    files, db, out = tmp_path / "bin", tmp_path / "store.db", tmp_path / "out.json"
    files.mkdir()
    static = build_elf(interpreter=False, needed=(), dynamic=(("FLAGS_1", 0x08000001),), symbols=())
    try:
        for name, data in ((b"a-\xff-app", build_elf(**NO_PIE)), (b"c-\xfe/tool", static)):
            raw = os.fsencode(files) + b"/" + name
            os.makedirs(os.path.dirname(raw), exist_ok=True)
            with open(raw, "wb") as stream:
                stream.write(bytes(data))
    except OSError:
        pytest.skip("this file system only accepts UTF-8 names")
    write(files, "b-app", build_elf(**NO_PIE))
    assert cli.main(["--db", str(db), "binary-scan", str(files), "--output", str(out)]) == 2
    exported = json.loads(out.read_text(encoding="utf-8"))
    assert [f["location"]["file_path"] for f in exported["findings"]] == ["a-\\xff-app", "b-app"]
    limitation = "Stack protector and FORTIFY not checked, statically linked: c-\\xfe/tool"
    assert exported["scan"]["limitations"] == [limitation]
    assert "Inspect a-\\xff-app without running it" in exported["findings"][0]["reproduction_steps"][0]
    client = create_app(db).test_client()
    page = client.get(f"/scans/{exported['scan']['id']}")
    assert page.status_code == 200 and "a-\\xff-app" in page.get_data(as_text=True)
    record, _ = scan(tmp_path, os.fsdecode(os.fsencode(files) + b"/c-\xfe"))
    assert record["scope"] == str(files) + "/c-\\xfe" and record["limitations"][0].endswith(": tool")


def grow(data, block):
    """Append block at an 8-byte boundary inside the LOAD segment and return its offset."""
    data.extend(b"\0" * (-len(data) % 8))
    offset = len(data)
    data.extend(block)
    patch_segment(data, "LOAD", "p_filesz", len(data))
    patch_segment(data, "LOAD", "p_memsz", len(data))
    return offset


def test_names_end_at_a_nul_or_after_256_bytes():
    name_at = binary._names(b"ab\0" + b"x" * 300 + b"\0tail")
    assert name_at(0) == b"ab" and name_at(2) == b"" and name_at(3) == b"x" * 256
    # An offset outside the table, or after its last NUL, names nothing.
    assert name_at(304) is None and name_at(305) is None and name_at(-1) is None and name_at(1 << 40) is None
    assert binary._names(b"")(0) is None


def test_crafted_name_tables_cannot_make_memory_grow(tmp_path):
    long_name = b"A" * 65_535 + b"\0"
    # 4,096 needed libraries that all share one name without an end in sight.
    needed = build_elf(needed=())
    strtab = grow(needed, long_name)
    entries = [(1, 0)] * 4096 + [(5, strtab), (10, len(long_name)), (0, 0)]
    dynamic = grow(needed, b"".join(struct.pack("<QQ", *entry) for entry in entries))
    patch_segment(patch_segment(needed, "DYNAMIC", "p_offset", dynamic), "DYNAMIC", "p_filesz", 16 * len(entries))
    # 4,096 sections that all have that name.
    sections = build_elf()
    names = grow(sections, long_name)
    table = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, names, len(long_name), 0, 0, 1, 0)
    other = struct.pack("<IIQQQQIIQQ", 0, 1, 0, 0, 0, 0, 0, 0, 1, 0)
    patch(sections, "e_shoff", grow(sections, bytes(64) + table + other * 4096))
    patch(patch(sections, "e_shnum", 4098), "e_shstrndx", 1)
    # Dynamic symbols whose names run on for 8 MiB.
    symbols = build_elf()
    dynstr = section_index(symbols, ".dynstr")
    patch_section(symbols, dynstr, "sh_offset", grow(symbols, b"A" * (8 << 20) + b"\0"))
    patch_section(symbols, dynstr, "sh_size", (8 << 20) + 1)
    budgets = {"needed": (needed, 8 << 20), "sections": (sections, 8 << 20), "symbols": (symbols, 12 << 20)}
    for name, (data, budget) in budgets.items():
        path = write(tmp_path, name, data)
        tracemalloc.start()
        try:
            facts = inspect_file(path)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < budget, name
    assert binary.MAX_NAME_BYTES == 256
    assert inspect_file(tmp_path / "needed").needed == ["A" * 256] * 4096
    assert gaps(tmp_path, sections)[0].unchecked == "no imported functions"
    assert facts.unchecked is None and not facts.canary


def search_path_gap(tmp_path, path, tag="RUNPATH", needed=("libc.so.6",), dynamic=HARDENED_DYNAMIC):
    """Return the details of the relative-library-path gap of a file, or None without one."""
    facts, found = gaps(tmp_path, build_elf(needed=needed, dynamic=dynamic + ((tag, path),)))
    assert found <= {"relative-library-path"}
    return details(facts, "relative-library-path") if found else None


def relative_entries(tmp_path, path, **kwargs):
    gap = search_path_gap(tmp_path, path, **kwargs)
    return None if gap is None else gap["relative_entries"]


def test_search_path_entries_that_the_gnu_loader_reads_relative_to_the_working_directory(tmp_path):
    # Absolute folders and folders under $ORIGIN, the folder of the file, are safe. The
    # GNU loader ignores an empty path, and splits only at colons.
    for path in ("/usr/lib", "/opt/app/lib:/usr/lib", "$ORIGIN", "$ORIGIN/../lib", "${ORIGIN}/lib",
                 "$ORIGIN.", "${ORIGIN}", "", "/usr/lib\nlib"):
        assert search_path_gap(tmp_path, path) is None, path
    assert search_path_gap(tmp_path, "lib:/opt/app/lib") == {
        "dynamic_tag": "RUNPATH",
        "relative_entries": ["lib"],
        "relative_entry_count": 1,
        "setuid_or_setgid": False,
        "secure_mode_entry_count": None,
    }
    # An empty entry is the working directory itself.
    assert relative_entries(tmp_path, ":/usr/lib") == [""]
    assert relative_entries(tmp_path, "/usr/lib:") == [""]
    assert relative_entries(tmp_path, "/usr/lib::/opt/lib") == [""]
    assert relative_entries(tmp_path, ":") == ["", ""]
    relative = [".", "./lib", "../lib", "~/lib", "lib/../lib", "usr/lib"]
    assert relative_entries(tmp_path, ":".join(relative)) == relative
    # $PLATFORM and $LIB expand to relative names, unknown names stay as written, and
    # $ORIGIN followed by a letter, digit or underscore is another name.
    names = ["$PLATFORM/lib", "${LIB}", "$LIB", "$FOO/lib", "$ORIGINAL", "$ORIGIN_X", "${ORIGIN", "x$ORIGIN"]
    names.append("$")
    assert relative_entries(tmp_path, ":".join(names)) == names
    assert search_path_gap(tmp_path, "lib", tag="RPATH")["dynamic_tag"] == "RPATH"
    assert working_directory_entries(b"lib:/usr/lib:", False) == [b"lib", b""]


def crafted_path(text, bits=64, wrap=False):
    """Return a file whose RUNPATH is text, placed where the file bytes of its LOAD segment end.

    With wrap, DT_STRTAB lies past the text and the RUNPATH value wraps around the
    address space back to it.
    """
    data = build_elf(bits=bits, needed=())
    code = "<QQ" if bits == 64 else "<II"
    width = struct.calcsize(code)
    dynamic_at = len(data) + -len(data) % 8
    shift = 0x100 if wrap else 0
    entries = [(29, -shift % (1 << bits)), (5, dynamic_at + 4 * width + shift), (10, len(text)), (0, 0)]
    assert grow(data, b"".join(struct.pack(code, *entry) for entry in entries)) == dynamic_at
    assert grow(data, text) == dynamic_at + 4 * width
    patch_segment(data, "DYNAMIC", "p_offset", dynamic_at)
    return patch_segment(data, "DYNAMIC", "p_filesz", 4 * width)


def test_search_paths_are_read_where_the_loader_reads_them(tmp_path):
    # The loaders read the string at DT_STRTAB plus the entry and never check DT_STRSZ.
    # They read the needed names the same way, which decide between the GNU and musl rules.
    for strsz in (0, 0x10, 0x100000):
        data = build_elf(dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib:/opt/app/lib"),), strsz=strsz)
        assert details(inspect_file(write(tmp_path, "strsz", data)), "relative-library-path")[
            "relative_entries"
        ] == ["lib"], strsz
        dynamic = HARDENED_DYNAMIC + (("RUNPATH", "/x\nlib"),)
        musl = build_elf(needed=("libgreet.so", "libc.so"), dynamic=dynamic, strsz=strsz)
        assert details(inspect_file(write(tmp_path, "musl", musl)), "relative-library-path")[
            "relative_entries"
        ] == ["lib"], strsz
        assert gaps(tmp_path, build_elf(dynamic=dynamic, strsz=strsz))[1] == set(), strsz
    # The path is read through the segment that holds its address, as in a fixed-address
    # program, without any needed library, and not at all from outside the loadable segments.
    fixed = build_elf(elf_type=2, dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib"),))
    assert gaps(tmp_path, fixed)[1] == {"no-pie", "relative-library-path"}
    assert relative_entries(tmp_path, "lib", needed=()) == ["lib"]
    assert search_path_gap(tmp_path, 1 << 20) is None
    # Addresses wrap around at the width of the ELF class, as in the loaders.
    for bits in (64, 32):
        assert gaps(tmp_path, crafted_path(b"lib\0", bits))[1] == {"relative-library-path"}
        assert gaps(tmp_path, crafted_path(b"lib\0", bits, wrap=True))[1] == {"relative-library-path"}
    # A string that runs on to the end of its segment's file bytes is cut there, unless
    # the segment is writable and longer in memory, which the loaders fill with zeros.
    assert gaps(tmp_path, crafted_path(b"lib:/x\0"))[1] == {"relative-library-path"}
    assert gaps(tmp_path, crafted_path(b"lib:/x"))[1] == {"relative-library-path"}
    assert gaps(tmp_path, crafted_path(b"/x:lib"))[1] == set()
    assert gaps(tmp_path, crafted_path(b"/x:lib\0"))[1] == {"relative-library-path"}
    longest = b"/" * (MAX_SEARCH_PATH_BYTES - 3) + b":ab"
    for text, flags, extra, expected in (
        (b"/x:lib", "RW", 1, {"relative-library-path"}),
        (b"/x:lib", "R", 1, set()),
        (b"/x:lib", "RW", 0, set()),
        # The 64 KiB bound still holds there.
        (longest, "RW", 1, {"relative-library-path"}),
        (longest + b"c", "RW", 1, set()),
    ):
        data = crafted_path(text)
        patch_segment(data, "LOAD", "p_flags", segment_flags(flags))
        patch_segment(data, "LOAD", "p_memsz", len(data) + extra)
        assert gaps(tmp_path, data)[1] == expected, (text[-6:], flags, extra)
    # A segment outside the file leaves the names and the path unknown, not an error.
    data = build_elf(dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib"),))
    facts, found = gaps(tmp_path, patch_segment(data, "LOAD", "p_offset", 1 << 30))
    assert facts.needed is None and facts.search_path is None and found == set()


def test_runpath_replaces_rpath_and_the_last_entry_counts(tmp_path):
    both = (("RPATH", "lib"), ("RUNPATH", "/usr/lib"))
    assert search_path_gap(tmp_path, "/opt/lib", tag="RUNPATH", dynamic=HARDENED_DYNAMIC + both) is None
    for pair in ((("RPATH", "/usr/lib"), ("RUNPATH", "lib")), (("RUNPATH", "lib"), ("RPATH", "/usr/lib"))):
        facts, found = gaps(tmp_path, build_elf(dynamic=HARDENED_DYNAMIC + pair))
        assert details(facts, "relative-library-path")["dynamic_tag"] == "RUNPATH"
    repeated = HARDENED_DYNAMIC + (("RUNPATH", "lib"),)
    assert search_path_gap(tmp_path, "/usr/lib", dynamic=repeated) is None
    repeated = HARDENED_DYNAMIC + (("RUNPATH", "/usr/lib"),)
    assert relative_entries(tmp_path, "lib", dynamic=repeated) == ["lib"]


def test_musl_skips_empty_entries_and_paths_with_other_names(tmp_path):
    for libc in ("libc.so", "libc.musl-x86_64.so.1"):
        def entries(path):
            return relative_entries(tmp_path, path, needed=("libgreet.so", libc))

        assert entries(":/usr/lib") is None and entries("/usr/lib:") is None and entries("/a::/b") is None
        assert entries("lib:/usr/lib") == ["lib"] and entries(".::lib") == [".", "lib"]
        # musl splits at newlines too.
        assert entries("/usr/lib\nlib") == ["lib"]
        # It expands $ORIGIN and ${ORIGIN}, also when a letter follows.
        assert entries("lib:$ORIGIN/x:${ORIGIN}:$ORIGINAL") == ["lib"]
        # Any other name makes musl ignore the whole path.
        for other in ("$LIB", "$PLATFORM/lib", "${LIB}", "$FOO", "${ORIGIN", "$"):
            assert entries(f"lib:{other}") is None, other
    # glibc's libc.so.6 and other libraries are read as the GNU loader reads them.
    assert relative_entries(tmp_path, ":/usr/lib", needed=("libc.so.6",)) == [""]
    assert relative_entries(tmp_path, ":/usr/lib", needed=("libc.so.7", "libmusl.so")) == [""]
    # musl never searches a folder of 510 bytes or more, even with $ORIGIN expanded to
    # nothing, and the GNU loader has no such limit.
    kept = [b"x" * 509 + name for name in (b"", b"$ORIGIN", b"${ORIGIN}")]
    skipped = [b"x" * 510 + name for name in (b"", b"$ORIGIN", b"${ORIGIN}")]
    assert working_directory_entries(b":".join(kept + skipped), False, musl=True) == kept
    assert working_directory_entries(b"x" * 600, False) == [b"x" * 600]
    # A musl path that was cut could name another variable later, so none of it is judged.
    assert working_directory_entries(b"lib\n/us", True, musl=True) == []


def test_secure_mode_entries():
    # In secure mode, as for set-user-ID programs, the GNU loader drops the entries that
    # use $ORIGIN anywhere but at their start, and musl ignores a path that uses it.
    path = b"lib:x$ORIGIN:$ORIGIN/y:${ORIGIN}z:a${ORIGIN}:$ORIGIN_X:"
    assert working_directory_entries(path, False) == [b"lib", b"x$ORIGIN", b"a${ORIGIN}", b"$ORIGIN_X", b""]
    assert working_directory_entries(path, False, secure=True) == [b"lib", b"$ORIGIN_X", b""]
    assert working_directory_entries(b"lib:x$ORIGIN", True, secure=True) == [b"lib"]
    assert working_directory_entries(b"lib:$ORIGIN/y", False, musl=True) == [b"lib"]
    assert working_directory_entries(b"lib:$ORIGIN/y", False, musl=True, secure=True) == []
    assert working_directory_entries(b"lib:/y", False, musl=True, secure=True) == [b"lib"]


def test_search_path_evidence_is_bounded_and_escaped(tmp_path):
    many = [f"lib{index}" for index in range(13)]
    gap = search_path_gap(tmp_path, ":".join(many))
    assert gap["relative_entries"] == many[:12] and gap["relative_entry_count"] == 13
    assert relative_entries(tmp_path, "x" * 300) == ["x" * 256]
    assert relative_entries(tmp_path, b"lib\xff:/usr/lib") == ["lib\\xff"]
    assert relative_entries(tmp_path, "biblioth\u00e8que") == ["biblioth\u00e8que"]
    # A path is read up to 64 KiB, and an entry that may go on past that is not judged.
    assert MAX_SEARCH_PATH_BYTES == 65_536
    exact = "/" * (MAX_SEARCH_PATH_BYTES - 4) + ":lib"
    assert relative_entries(tmp_path, exact) == ["lib"]
    longer = "/" * (MAX_SEARCH_PATH_BYTES - 3) + ":lib"
    assert search_path_gap(tmp_path, longer) is None
    assert relative_entries(tmp_path, "lib:" + "/" * MAX_SEARCH_PATH_BYTES + ":tail") == ["lib"]
    assert working_directory_entries(b"lib:/us", True) == [b"lib"]
    huge = build_elf(dynamic=HARDENED_DYNAMIC + (("RUNPATH", ":" * (8 << 20)),))
    path = write(tmp_path, "huge", huge)
    tracemalloc.start()
    try:
        facts = inspect_file(path)
        gap = details(facts, "relative-library-path")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert gap["relative_entry_count"] == MAX_SEARCH_PATH_BYTES and peak < 24 << 20


def test_set_id_programs_with_a_relative_search_path_are_high(tmp_path):
    files, db, out = tmp_path / "bin", tmp_path / "store.db", tmp_path / "out.json"
    relative = dict(dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib:/opt/app/lib"),))
    origin = dict(dynamic=HARDENED_DYNAMIC + (("RUNPATH", "x$ORIGIN/lib:/opt/app/lib"),))
    musl = dict(needed=("libc.so",), dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib:$ORIGIN/x"),))
    library = dict(interpreter=False, dynamic=HARDENED_DYNAMIC[:3] + (("RUNPATH", "lib"),))
    no_canary = dict(relative, symbols=(("__libc_start_main", "UND"), ("__memcpy_chk", "UND")))
    files_and_results = {
        # name: (mode, file, severity, setuid_or_setgid, secure_mode_entry_count)
        "plain": (0o755, relative, "medium", False, None),
        "setgid": (0o2755, relative, "high", True, 1),
        "setuid": (0o4755, relative, "high", True, 1),
        # Linux ignores set-group-ID without group execute permission and runs nothing
        # without an execute bit.
        "setgid-group-cannot-run": (0o2745, relative, "medium", False, None),
        "setuid-nobody-can-run": (0o4644, relative, "medium", False, None),
        # Secure mode drops entries that use $ORIGIN but do not start with it, and musl
        # then ignores the whole search path of a program that uses $ORIGIN.
        "setuid-origin": (0o4755, origin, "medium", True, 0),
        "setuid-musl": (0o4755, musl, "medium", True, 0),
        # A shared library does not run as a program.
        "setuid-library": (0o4755, library, "medium", False, None),
        # Other rules keep their severity.
        "setuid-no-canary": (0o4755, no_canary, "high", True, 1),
    }
    for name, (mode, arguments, *_) in files_and_results.items():
        path = write(files, name, build_elf(**arguments))
        os.chmod(path, mode)
        if os.stat(path).st_mode & 0o7777 != mode:
            pytest.skip("this file system does not keep set-user-ID and set-group-ID bits")
    assert cli.main(["--db", str(db), "binary-scan", str(files), "--output", str(out)]) == 0
    exported = json.loads(out.read_text(encoding="utf-8"))
    found = {(item["location"]["file_path"], item["check_id"]): item for item in exported["findings"]}
    assert found.pop(("setuid-no-canary", "binary.no-stack-protector"))["severity"] == "low"
    assert set(found) == {(name, "binary.relative-library-path") for name in files_and_results}
    for name, (_, _, severity, raised, count) in files_and_results.items():
        item = found[name, "binary.relative-library-path"]
        verification = item["evidence"]["verification"]
        assert item["severity"] == severity, name
        assert (verification["setuid_or_setgid"], verification["secure_mode_entry_count"]) == (raised, count)
    item = found["setuid", "binary.relative-library-path"]
    assert item["confidence"] == "suspected"
    assert item["owasp"] == {"edition": "2021", "category": "A05:2021", "name": "Security Misconfiguration"}
    assert item["evidence"]["verification"] == {
        "method": "elf-inspection",
        "pattern_id": "relative-library-path",
        "elf_class": "ELF64",
        "byte_order": "little-endian",
        "machine": "x86-64",
        "elf_type": "DYN (position-independent executable or shared library)",
        "dynamic_tag": "RUNPATH",
        "relative_entries": ["lib"],
        "relative_entry_count": 1,
        "setuid_or_setgid": True,
        "secure_mode_entry_count": 1,
        "executed": False,
    }
    assert "depends on the folders that the file is run from" in item["description"]
    assert "Missing hardening" not in item["description"] and "$ORIGIN" in item["remediation"]
    assert "readelf -dW shows a RUNPATH" in item["reproduction_steps"][0]
    page = create_app(db).test_client().get(f"/findings/{item['id']}").get_data(as_text=True)
    assert "Header checks show a library search path relative to the working directory" in page
    assert "missing build hardening" not in page


def test_text_relocations_have_two_spellings(tmp_path):
    for dynamic, expected in (
        (HARDENED_DYNAMIC + (("TEXTREL", 0),), {"textrel_entry": True, "df_textrel": False}),
        (PLT + (("FLAGS", 0xC), ("FLAGS_1", 0x08000001)), {"textrel_entry": False, "df_textrel": True}),
        (PLT + (("TEXTREL", 0), ("FLAGS", 0xC)), {"textrel_entry": True, "df_textrel": True}),
    ):
        facts, found = gaps(tmp_path, build_elf(dynamic=dynamic))
        assert found == {"text-relocations"} and details(facts, "text-relocations") == expected
    # A later FLAGS entry replaces an earlier one, as in the GNU loader.
    assert gaps(tmp_path, build_elf(dynamic=PLT + (("FLAGS", 0xC), ("FLAGS", 0x8))))[1] == set()
    assert gaps(tmp_path, build_elf(dynamic=PLT + (("FLAGS", 0xB),)))[1] == set()


def test_cli_binary_scan_exports_whole_file_findings(tmp_path):
    files, db, out = tmp_path / "bin", tmp_path / "store.db", tmp_path / "out.json"
    write(files, "hardened", build_elf())
    write(files, "lib/libplugin.so", build_elf(interpreter=False, dynamic=PLT, needed=("libc.so.6",)))
    assert cli.main(["--db", str(db), "binary-scan", str(files), "--output", str(out)]) == 0
    exported = json.loads(out.read_text(encoding="utf-8"))
    assert exported["scan"]["status"] == "completed" and exported["scan"]["scan_type"] == "SAST"
    [item] = exported["findings"]
    assert item["check_id"] == "binary.partial-relro" and item["title"].startswith("Partial RELRO")
    assert (item["severity"], item["confidence"]) == ("low", "suspected")
    assert item["owasp"] == {"edition": "2021", "category": "A05:2021", "name": "Security Misconfiguration"}
    assert item["location"] == {
        "kind": "SAST", "url": None, "method": None, "parameter": None, "input_location": None,
        "file_path": "lib/libplugin.so", "line": None, "pattern_id": "partial-relro",
    }
    assert item["evidence"]["source"] is None and item["evidence"]["request"] is None
    assert item["evidence"]["verification"] == {
        "method": "elf-inspection",
        "pattern_id": "partial-relro",
        "elf_class": "ELF64",
        "byte_order": "little-endian",
        "machine": "x86-64",
        "elf_type": "DYN (position-independent executable or shared library)",
        "gnu_relro": True,
        "bind_now": False,
        "plt_relocations": True,
        "executed": False,
    }
    assert "lib/libplugin.so" in item["reproduction_steps"][0] and "readelf -dW" in item["reproduction_steps"][0]
    assert "Missing hardening makes other bugs easier to exploit" in item["description"]
    assert "-Wl,-z,now" in item["remediation"]

    single = files / "hardened"
    program = write(files, "app", build_elf(bits=32, big=True, **NO_PIE))
    assert cli.main(["--db", str(db), "binary-scan", str(program)]) == 0
    with Repository(db) as repository:
        [latest] = repository.list_scans(limit=1)
        [item] = repository.list_findings(latest["id"])
    assert item["location"]["file_path"] == "app" and item["check_id"] == "binary.no-pie"
    assert item["evidence"]["verification"] == {
        "method": "elf-inspection",
        "pattern_id": "no-pie",
        "elf_class": "ELF32",
        "byte_order": "big-endian",
        "machine": "PowerPC",
        "elf_type": "EXEC (fixed-address executable)",
        "executed": False,
    }
    write(files, "object.o", build_elf(elf_type=1))
    assert cli.main(["--db", str(db), "binary-scan", str(files / "object.o")]) == 2
    (files / "link").symlink_to(single)
    write(files, "notes.txt", b"text")
    for bad in (
        ["binary-scan", str(files / "notes.txt")],
        ["binary-scan", str(files / "link")],
        ["binary-scan", str(files / "missing")],
        ["binary-scan", str(files), "--max-files", "0"],
        ["binary-scan", str(files), "--max-files", "100001"],
    ):
        assert cli.main(["--db", str(db), *bad]) == 1


def test_contract_allows_a_null_line_only_for_binary_checks():
    record = finding(
        "binary.no-pie",
        "Executable is not position independent",
        location("SAST", file_path="bin/app", pattern_id="no-pie"),
        severity="low",
        description="d",
        remediation="r",
        reproduction_steps=[],
        evidence={},
        category="A05:2021",
        name="Security Misconfiguration",
    )
    assert normalize_finding(record)["location"]["line"] is None
    for change in (
        {"location": {**record["location"], "line": 3}},
        {"check_id": "sast.eval"},
        {"confidence": "confirmed"},
        {"owasp": {"edition": "2021", "category": "A04:2021", "name": "Insecure Design"}},
        {"location": {**record["location"], "file_path": "/usr/bin/app"}},
    ):
        with pytest.raises(ValueError):
            normalize_finding({**record, **change})


def test_dashboard_shows_binary_findings_without_a_line(tmp_path):
    files, db, out = tmp_path / "bin", tmp_path / "store.db", tmp_path / "out.json"
    write(files, "app", build_elf(**NO_PIE))
    assert cli.main(["--db", str(db), "binary-scan", str(files), "--output", str(out)]) == 0
    exported = json.loads(out.read_text(encoding="utf-8"))
    scan_id, [item] = exported["scan"]["id"], exported["findings"]
    client = create_app(db).test_client()
    listing = client.get(f"/scans/{scan_id}").get_data(as_text=True)
    assert '<code class="path">app</code>' in listing and "app:None" not in listing
    assert 'value="A05:2021"' in listing and "Security Misconfiguration" in listing
    page = client.get(f"/findings/{item['id']}").get_data(as_text=True)
    assert "Header checks show missing build hardening" in page and "Lightweight pattern" not in page
    assert "relative to the working directory" not in page
    assert "ELF header and dynamic table inspection (file not executed)" in page
    assert "Confirmed</span>" not in page and "readelf -h shows Type: EXEC" in page
    filtered = client.get(f"/scans/{scan_id}/export.json?owasp=A05:2021").get_json()
    assert [f["id"] for f in filtered["findings"]] == [item["id"]]


PROGRAM = r"""
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buffer[64];
    strcpy(buffer, argc > 1 ? argv[1] : "fixture");
    printf("%s %zu\n", buffer, strlen(buffer));
    return 0;
}
"""
RWX_SECTION = '__asm__(".section .fixture_rwx,\\"awx\\",@progbits\\n.byte 0\\n.previous");\n'
HARDENED = [
    "-O2",
    "-fPIE",
    "-pie",
    "-fstack-protector-strong",
    "-U_FORTIFY_SOURCE",
    "-D_FORTIFY_SOURCE=2",
    "-Wl,-z,relro",
    "-Wl,-z,now",
    "-Wl,-z,noexecstack",
]
COMPILED = {
    "hardened": ({}, set()),
    "no-pie": ({"-fPIE": "-fno-PIE", "-pie": "-no-pie"}, {"no-pie"}),
    "execstack": ({"-Wl,-z,noexecstack": "-Wl,-z,execstack"}, {"executable-stack"}),
    "norelro": ({"-Wl,-z,relro": "-Wl,-z,norelro"}, {"no-relro"}),
    "lazy": ({"-Wl,-z,now": "-Wl,-z,lazy"}, {"partial-relro"}),
    "no-stack-protector": ({"-fstack-protector-strong": "-fno-stack-protector"}, {"no-stack-protector"}),
    "no-fortify": ({"-D_FORTIFY_SOURCE=2": "-U_FORTIFY_SOURCE"}, {"no-fortify"}),
}


def compile_program(tmp_path, compiler, flags, *extra):
    if shutil.which(compiler) is None:
        pytest.skip(f"{compiler} is not installed")
    (tmp_path / "program.c").write_text(PROGRAM, encoding="utf-8")
    sources = [str(tmp_path / "program.c")]
    for index, text in enumerate(extra):
        (tmp_path / f"extra{index}.c").write_text(text, encoding="utf-8")
        sources.append(str(tmp_path / f"extra{index}.c"))
    output = tmp_path / "program"
    built = subprocess.run([compiler, *flags, *sources, "-o", str(output)], capture_output=True, text=True)
    if built.returncode:
        pytest.skip(f"{compiler} cannot link here: {built.stderr.strip()[-200:]}")
    return output


@pytest.mark.parametrize("case", COMPILED)
def test_gcc_builds_report_exactly_the_disabled_protection(tmp_path, case):
    swaps, expected = COMPILED[case]
    program = compile_program(tmp_path, "gcc", [swaps.get(flag, flag) for flag in HARDENED])
    facts = inspect_file(program)
    assert {rule for rule, _ in hardening_gaps(facts)} == expected and facts.unchecked is None


def test_compiled_writable_code_section_and_static_pie(tmp_path):
    program = compile_program(tmp_path, "gcc", HARDENED, RWX_SECTION)
    assert {rule for rule, _ in hardening_gaps(inspect_file(program))} == {"writable-executable-segment"}
    program = compile_program(tmp_path, "gcc", [*HARDENED, "-static-pie"])
    facts = inspect_file(program)
    assert hardening_gaps(facts) == [] and facts.unchecked == "statically linked"
    assert facts.elf_type == 3 and facts.pie_flag and not facts.interpreter
    lazy = [{"-Wl,-z,now": "-Wl,-z,lazy"}.get(flag, flag) for flag in HARDENED]
    facts = inspect_file(compile_program(tmp_path, "gcc", [*lazy, "-static-pie"]))
    assert [rule for rule, _ in hardening_gaps(facts)] == ["partial-relro"]


@pytest.mark.parametrize("compiler", ["clang", "s390x-linux-gnu-gcc"])
def test_other_compilers_and_big_endian_builds(tmp_path, compiler):
    facts = inspect_file(compile_program(tmp_path, compiler, HARDENED))
    assert hardening_gaps(facts) == [] and facts.symbol_checks and facts.canary
    no_pie = [{"-fPIE": "-fno-PIE", "-pie": "-no-pie"}.get(flag, flag) for flag in HARDENED]
    facts = inspect_file(compile_program(tmp_path, compiler, no_pie))
    assert [rule for rule, _ in hardening_gaps(facts)] == ["no-pie"]
    assert facts.big_endian is (compiler == "s390x-linux-gnu-gcc")


SEARCH_PATHS = {
    "relative": (["-Wl,-rpath,lib:$ORIGIN/../lib"], ("RUNPATH", ["lib"])),
    "empty": (["-Wl,-rpath,/opt/app/lib:"], ("RUNPATH", [""])),
    "rpath": (["-Wl,--disable-new-dtags", "-Wl,-rpath,.:/opt/app/lib"], ("RPATH", ["."])),
    "platform": (["-Wl,-rpath,$PLATFORM/lib:$LIB"], ("RUNPATH", ["$PLATFORM/lib", "$LIB"])),
    "origin": (["-Wl,-rpath,$ORIGIN/../lib:/opt/app/lib"], None),
}
TEXT_RELOCATION = (
    '__asm__(".pushsection .text\\n.globl answer\\n.type answer, @function\\nanswer:\\n'
    'movq table(%rip), %rax\\nret\\ntable:\\n.quad answer\\n.popsection");\n'
)


@pytest.mark.parametrize("case", SEARCH_PATHS)
def test_gcc_builds_with_library_search_paths(tmp_path, case):
    flags, expected = SEARCH_PATHS[case]
    facts = inspect_file(compile_program(tmp_path, "gcc", [*HARDENED, *flags]))
    found = dict(hardening_gaps(facts))
    if expected is None:
        assert found == {}
    else:
        assert set(found) == {"relative-library-path"}
        tag, entries = expected
        gap = found["relative-library-path"]
        assert (gap["dynamic_tag"], gap["relative_entries"]) == (tag, entries)


def test_gcc_shared_library_with_text_relocations(tmp_path):
    flags = [flag for flag in HARDENED if flag not in ("-fPIE", "-pie")]
    library = compile_program(tmp_path, "gcc", ["-shared", "-fPIC", *flags, "-Wl,-z,notext"], TEXT_RELOCATION)
    facts = inspect_file(library)
    assert hardening_gaps(facts) == [("text-relocations", {"textrel_entry": True, "df_textrel": True})]
    facts = inspect_file(compile_program(tmp_path, "gcc", ["-shared", "-fPIC", *flags]))
    assert hardening_gaps(facts) == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("lib:/opt/app/lib", ["lib"]),
        (":/opt/app/lib", None),
        ("lib:$LIB", None),
        ("lib:$ORIGIN/../lib", ["lib"]),
    ],
)
def test_musl_builds_are_read_as_musl_reads_them(tmp_path, path, expected):
    flags = [flag for flag in HARDENED if "FORTIFY" not in flag]
    facts = inspect_file(compile_program(tmp_path, "musl-gcc", [*flags, f"-Wl,-rpath,{path}"]))
    assert facts.musl and facts.needed == ["libc.so"]
    found = dict(hardening_gaps(facts))
    assert set(found) <= {"relative-library-path"}
    assert (found["relative-library-path"]["relative_entries"] if found else None) == expected
