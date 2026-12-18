"""Small synthetic ELF files for the binary hardening tests.

Each file has one read-only LOAD segment over the whole file, so dynamic table
addresses map to file offsets the way linker output does. The defaults describe
a hardened PIE program linked against glibc.
"""

import struct

SEGMENT_TYPES = {"LOAD": 1, "DYNAMIC": 2, "INTERP": 3, "GNU_STACK": 0x6474E551, "GNU_RELRO": 0x6474E552}
DYNAMIC_TAGS = {
    "NEEDED": 1,
    "PLTRELSZ": 2,
    "STRTAB": 5,
    "STRSZ": 10,
    "RPATH": 15,
    "TEXTREL": 22,
    "JMPREL": 23,
    "BIND_NOW": 24,
    "RUNPATH": 29,
    "FLAGS": 30,
    "FLAGS_1": 0x6FFFFFFB,
}
BINDINGS = {"LOCAL": 0, "GLOBAL": 1, "WEAK": 2}
SYMBOL_TYPES = {"NOTYPE": 0, "OBJECT": 1, "FUNC": 2}
HARDENED_SEGMENTS = (("GNU_STACK", "RW"), ("GNU_RELRO", "R"))
HARDENED_DYNAMIC = (("JMPREL", 0x1000), ("PLTRELSZ", 24), ("FLAGS", 0x8), ("FLAGS_1", 0x08000001))
HARDENED_SYMBOLS = (
    ("__libc_start_main", "UND"),
    ("__stack_chk_fail", "UND"),
    ("__memcpy_chk", "UND"),
    ("memcpy", "UND"),
)
SEGMENT_FIELDS = {
    64: {"p_type": (0, "I"), "p_flags": (4, "I"), "p_offset": (8, "Q"), "p_filesz": (32, "Q"), "p_memsz": (40, "Q")},
    32: {"p_type": (0, "I"), "p_offset": (4, "I"), "p_filesz": (16, "I"), "p_memsz": (20, "I"), "p_flags": (24, "I")},
}
SECTION_FIELDS = {
    64: {"sh_name": (0, "I"), "sh_type": (4, "I"), "sh_flags": (8, "Q"), "sh_offset": (24, "Q"), "sh_size": (32, "Q"),
         "sh_link": (40, "I"), "sh_entsize": (56, "Q")},
    32: {"sh_name": (0, "I"), "sh_type": (4, "I"), "sh_flags": (8, "I"), "sh_offset": (16, "I"), "sh_size": (20, "I"),
         "sh_link": (24, "I"), "sh_entsize": (36, "I")},
}
HEADER_FIELDS = {
    64: {"e_phoff": (32, "Q"), "e_shoff": (40, "Q"), "e_phentsize": (54, "H"), "e_phnum": (56, "H"),
         "e_shentsize": (58, "H"), "e_shnum": (60, "H"), "e_shstrndx": (62, "H")},
    32: {"e_phoff": (28, "I"), "e_shoff": (32, "I"), "e_phentsize": (42, "H"), "e_phnum": (44, "H"),
         "e_shentsize": (46, "H"), "e_shnum": (48, "H"), "e_shstrndx": (50, "H")},
}


def segment_flags(text):
    return (4 if "R" in text else 0) | (2 if "W" in text else 0) | (1 if "E" in text else 0)


def _align(data, size=8):
    data.extend(b"\0" * (-len(data) % size))
    return len(data)


def build_elf(
    *,
    bits=64,
    big=False,
    elf_type=3,
    machine=None,
    segments=HARDENED_SEGMENTS,
    interpreter=True,
    dynamic=HARDENED_DYNAMIC,
    needed=("libc.so.6",),
    symbols=HARDENED_SYMBOLS,
    sections=(),
    comment=None,
    text_nobits=False,
    section_headers=True,
    empty_dynamic=False,
    rodata=None,
    strsz=None,
):
    """Return the bytes of an ELF file as a bytearray.

    segments: (type, flags) or (type, flags, memsz) pairs besides the whole-file LOAD.
    dynamic: (tag, value) pairs, or None for no dynamic segment. A str or bytes value,
    as for RPATH and RUNPATH, goes into the string table and its offset becomes the
    value. DT_NEEDED, DT_STRTAB and DT_STRSZ are added, and strsz replaces the true
    size of the string table in DT_STRSZ. symbols: (name, "UND" or "DEF", binding,
    type) tuples with binding GLOBAL and type FUNC by default, or None for no .dynsym.
    text_nobits and empty_dynamic shape the file like the output of objcopy
    --only-keep-debug. rodata gives the bytes of a .rodata section.
    """
    order = ">" if big else "<"
    if machine is None:
        machine = {(64, False): 62, (64, True): 22, (32, False): 3, (32, True): 20}[bits, big]
    ehsize, phentsize, shentsize = (64, 56, 64) if bits == 64 else (52, 32, 40)
    symbol_size = 24 if bits == 64 else 16
    base = 0x400000 if elf_type == 2 else 0
    specs = [("LOAD", "R")] + [tuple(s) for s in segments]
    if interpreter:
        specs.append(("INTERP", "R"))
    if dynamic is not None:
        specs.append(("DYNAMIC", "RW"))
    data = bytearray(ehsize + len(specs) * phentsize)

    interp_at = _align(data)
    data += b"/lib/ld-fixture.so.1\0"
    strings, offsets = bytearray(b"\0"), {}
    texts = [value for _, value in dynamic or () if isinstance(value, (str, bytes))]
    for name in [*needed, *(symbol[0] for symbol in symbols or ()), *texts]:
        if name not in offsets:
            offsets[name] = len(strings)
            strings += (name if isinstance(name, bytes) else name.encode()) + b"\0"
    dynstr_at = _align(data)
    data += strings
    dynsym_at = _align(data)
    data += bytes(symbol_size)
    for name, where, *rest in symbols or ():
        binding, kind = (rest + ["GLOBAL", "FUNC"][len(rest):])[:2]
        info = BINDINGS[binding] << 4 | SYMBOL_TYPES[kind]
        shndx = 0 if where == "UND" else 1
        if bits == 64:
            data += struct.pack(order + "IBBHQQ", offsets[name], info, 0, shndx, 0, 0)
        else:
            data += struct.pack(order + "IIIBBH", offsets[name], 0, 0, info, 0, shndx)
    dynsym_end = len(data)
    dynamic_at = _align(data)
    if dynamic is not None:
        entries = [("NEEDED", offsets[name]) for name in needed]
        for tag, value in dynamic:
            entries.append((tag, offsets[value] if isinstance(value, (str, bytes)) else value))
        entries += [("STRTAB", base + dynstr_at), ("STRSZ", len(strings) if strsz is None else strsz), (0, 0)]
        for tag, value in entries:
            data += struct.pack(order + ("QQ" if bits == 64 else "II"), DYNAMIC_TAGS.get(tag, tag), value)
    dynamic_end = len(data)
    comment_at = len(data)
    data += comment or b""
    rodata_at = len(data)
    data += rodata or b""

    rows = [("", 0, 0, 0, 0, 0, 0), (".text", 8 if text_nobits else 1, 0x6, 0, 0, 0, 0)]
    if symbols is not None or dynamic is not None:
        rows.append((".dynstr", 3, 0x2, dynstr_at, len(strings), 0, 0))
    if symbols is not None:
        rows.append((".dynsym", 11, 0x2, dynsym_at, dynsym_end - dynsym_at, len(rows) - 1, symbol_size))
    if dynamic is not None:
        rows.append((".dynamic", 6, 0x3, dynamic_at, dynamic_end - dynamic_at, 2, 0))
    if comment is not None:
        rows.append((".comment", 1, 0x30, comment_at, len(comment), 0, 0))
    if rodata is not None:
        rows.append((".rodata", 1, 0x2, rodata_at, len(rodata), 0, 0))
    rows += [(name, 1, 0x2, 0, 0, 0, 0) for name in sections]
    rows.append((".shstrtab", 3, 0, 0, 0, 0, 0))
    names, name_at = bytearray(b"\0"), []
    for row in rows:
        name_at.append(len(names) if row[0] else 0)
        if row[0]:
            names += row[0].encode() + b"\0"
    shstrtab_at = len(data)
    data += names
    rows[-1] = (".shstrtab", 3, 0, shstrtab_at, len(names), 0, 0)
    shoff = _align(data) if section_headers else 0
    if section_headers:
        for (name, kind, flags, offset, size, link, entsize), at in zip(rows, name_at):
            info = 1 if kind == 11 else 0
            if bits == 64:
                data += struct.pack(order + "IIQQQQIIQQ", at, kind, flags, 0, offset, size, link, info, 1, entsize)
            else:
                data += struct.pack(order + "IIIIIIIIII", at, kind, flags, 0, offset, size, link, info, 1, entsize)

    headers = bytearray()
    for index, (kind, flags, *memsz) in enumerate(specs):
        offset, vaddr, filesz = 0, base, 0x10
        size = memsz[0] if memsz else 0x10
        if index == 0:
            filesz = size = len(data)
        elif kind == "LOAD":
            vaddr, filesz = base + 0x200000 * index, 0
        elif kind == "GNU_STACK":
            vaddr, filesz, size = 0, 0, 0
        elif kind == "INTERP":
            offset, vaddr, filesz, size = interp_at, base + interp_at, 22, 22
        elif kind == "DYNAMIC":
            offset, vaddr = dynamic_at, base + dynamic_at
            size = dynamic_end - dynamic_at
            filesz = 0 if empty_dynamic else size
        fields = (SEGMENT_TYPES[kind], segment_flags(flags), offset, vaddr, vaddr, filesz, size, 8)
        if bits == 64:
            headers += struct.pack(order + "IIQQQQQQ", *fields)
        else:
            p_type, p_flags, *rest = fields
            headers += struct.pack(order + "IIIIIIII", p_type, *rest[:5], p_flags, rest[5])
    data[ehsize : ehsize + len(headers)] = headers
    ident = b"\x7fELF" + bytes((2 if bits == 64 else 1, 2 if big else 1, 1, 0)) + bytes(8)
    header = struct.pack(
        order + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH"),
        elf_type, machine, 1, 0, ehsize, shoff, 0, ehsize, phentsize, len(specs),
        shentsize if section_headers else 0, len(rows) if section_headers else 0,
        len(rows) - 1 if section_headers else 0,
    )
    data[: ehsize] = ident + header
    return data


def patch(data, field, value):
    """Overwrite one ELF header field in place."""
    bits = 64 if data[4] == 2 else 32
    offset, code = HEADER_FIELDS[bits][field]
    struct.pack_into((">" if data[5] == 2 else "<") + code, data, offset, value)
    return data


def read_field(data, field):
    bits = 64 if data[4] == 2 else 32
    offset, code = HEADER_FIELDS[bits][field]
    return struct.unpack_from((">" if data[5] == 2 else "<") + code, data, offset)[0]


def _entry(data, table, size, index, fields, field):
    bits = 64 if data[4] == 2 else 32
    offset, code = fields[bits][field]
    return (">" if data[5] == 2 else "<") + code, read_field(data, table) + index * size[bits] + offset


def patch_segment(data, kind, field, value):
    """Overwrite a field of the last program header of the given type."""
    count = read_field(data, "e_phnum")
    for index in reversed(range(count)):
        code, offset = _entry(data, "e_phoff", {64: 56, 32: 32}, index, SEGMENT_FIELDS, "p_type")
        if struct.unpack_from(code, data, offset)[0] == SEGMENT_TYPES[kind]:
            code, offset = _entry(data, "e_phoff", {64: 56, 32: 32}, index, SEGMENT_FIELDS, field)
            struct.pack_into(code, data, offset, value)
            return data
    raise KeyError(kind)


def patch_section(data, index, field, value):
    """Overwrite a field of one section header."""
    code, offset = _entry(data, "e_shoff", {64: 64, 32: 40}, index, SECTION_FIELDS, field)
    struct.pack_into(code, data, offset, value)
    return data


def section_index(data, name):
    """Return the index of the section with the given name."""
    names = data[read_section(data, read_field(data, "e_shstrndx"), "sh_offset"):]
    for index in range(read_field(data, "e_shnum")):
        start = read_section(data, index, "sh_name")
        if names[start : names.index(b"\0", start)].decode() == name:
            return index
    raise KeyError(name)


def read_section(data, index, field):
    code, offset = _entry(data, "e_shoff", {64: 64, 32: 40}, index, SECTION_FIELDS, field)
    return struct.unpack_from(code, data, offset)[0]
