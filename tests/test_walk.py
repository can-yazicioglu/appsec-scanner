import os
import threading
from types import SimpleNamespace

import pytest

from appsec import sast as sast_module
from appsec import walk as walk_module
from appsec.repository import Repository
from appsec.sast import run_source_scan
from appsec.walk import FILE, LINK, OTHER, read_at_most, walk


def write(root, name, text="eval(user)\n"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def open_descriptors():
    return len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None


@pytest.fixture(params=[True, False], ids=["descriptors", "paths"])
def descriptors(request, monkeypatch):
    """Walk through folder descriptors, and again by path as on Windows."""
    if request.param and not walk_module.DESCRIPTORS:
        pytest.skip("Python cannot open files through folder descriptors here")
    monkeypatch.setattr(walk_module, "DESCRIPTORS", request.param)
    return request.param


def test_walk_lists_files_in_name_order_before_subfolders(tmp_path, descriptors):
    root, outside = tmp_path / "src", tmp_path / "outside"
    for name in ("b.py", "c.js", "a/z.py", "a/b.py", "a/c/d.py", "a/c/e/f.py", ".git/x.py", "build/y.py"):
        write(root, name)
    write(outside, "secret.py")
    os.mkfifo(root / "a" / "pipe.py")
    (root / "link.py").symlink_to(outside / "secret.py")
    (root / "dangling.py").symlink_to(outside / "missing.py")
    (root / "loop.py").symlink_to(root / "loop.py")
    # Links to folders are left out, also when their name looks like a file's.
    (root / "folder-link").symlink_to(outside, target_is_directory=True)
    (root / "chart.js").symlink_to(outside, target_is_directory=True)
    errors, limitations = [], []
    found = [(entry.path, entry.kind) for entry in walk(root, {".git", "build"}, errors, limitations)]
    assert errors == limitations == []
    assert found == [
        ("b.py", FILE),
        ("c.js", FILE),
        ("dangling.py", LINK),
        ("link.py", LINK),
        ("loop.py", LINK),
        ("a/b.py", FILE),
        ("a/pipe.py", OTHER),
        ("a/z.py", FILE),
        ("a/c/d.py", FILE),
        ("a/c/e/f.py", FILE),
    ]


def test_walk_entries_open_their_own_file(tmp_path, descriptors):
    root = tmp_path / "src"
    for name in ("one.py", "deep/two.py", "deep/er/three.py"):
        write(root, name, name)
    read = {}
    for entry in walk(root, set(), [], []):
        assert (entry.dir_fd is not None) is descriptors
        fd = entry.open()
        try:
            read[entry.path] = read_at_most(fd, 100).decode()
        finally:
            os.close(fd)
    assert read == {"one.py": "one.py", "deep/two.py": "deep/two.py", "deep/er/three.py": "deep/er/three.py"}


def test_walk_reports_folders_it_cannot_read_and_goes_on(tmp_path, monkeypatch, descriptors):
    root = tmp_path / "src"
    for name in ("a.py", "data/db.py", "listed/x.py", "src/server.py", "web/main.js"):
        write(root, name)
    real_open, real_scandir = os.open, os.scandir
    # data cannot be opened, and listed can be opened but not listed.
    unopened, unlisted = {"data", os.fspath(root / "data")}, {os.fspath(root / "listed")}

    def open_unless_refused(path, flags, *args, **kwargs):
        if os.fspath(path) in unopened:
            raise PermissionError(13, "Permission denied")
        fd = real_open(path, flags, *args, **kwargs)
        if os.fspath(path) == "listed":
            unlisted.add(fd)
        return fd

    def scandir_unless_refused(target):
        if target in unlisted or (not descriptors and target in unopened):
            # A closed descriptor's number is used again for the next folder.
            unlisted.discard(target)
            raise PermissionError(13, "Permission denied")
        return real_scandir(target)

    monkeypatch.setattr(os, "open", open_unless_refused)
    monkeypatch.setattr(os, "scandir", scandir_unless_refused)
    errors = []
    found = [entry.path for entry in walk(root, set(), errors, [])]
    assert found == ["a.py", "src/server.py", "web/main.js"]
    assert errors == [
        "Cannot read directory data: PermissionError.",
        "Cannot read directory listed: PermissionError.",
    ]
    unopened.add(os.fspath(root))
    errors = []
    assert list(walk(root, set(), errors, [])) == []
    assert errors == ["Cannot read directory .: PermissionError."]


def test_walk_reports_entries_whose_kind_cannot_be_read(tmp_path, monkeypatch, descriptors):
    root = tmp_path / "src"
    for name in ("a.py", "b.py", "c/d.py"):
        write(root, name)
    real_scandir = os.scandir

    class Unreadable:
        def __init__(self, entry):
            self.name = entry.name

        def is_symlink(self):
            raise PermissionError(13, "Permission denied")

    def scandir_with_unreadable(target):
        listing = real_scandir(target)

        class Listing:
            def __enter__(self):
                entries = listing.__enter__()
                return [Unreadable(entry) if entry.name == "b.py" else entry for entry in entries]

            def __exit__(self, *details):
                return listing.__exit__(*details)

        return Listing()

    monkeypatch.setattr(os, "scandir", scandir_with_unreadable)
    errors = []
    assert [entry.path for entry in walk(root, set(), errors, [])] == ["a.py", "c/d.py"]
    assert errors == ["Cannot read b.py: PermissionError."]


def test_walk_treats_junctions_like_links(monkeypatch):
    class Listed:
        def __init__(self, link=False, junction=None, file=False, folder=False, tag=0, leads=None):
            # leads is what a stat through a link finds: "folder", "file", "missing" or "loop".
            self.link, self.file, self.folder, self.tag, self.leads = link, file, folder, tag, leads
            if junction is not None:
                # Python 3.12 added is_junction, which is True only on Windows.
                self.is_junction = lambda: junction

        def is_symlink(self):
            return self.link

        def is_file(self, follow_symlinks=True):
            assert follow_symlinks is False
            return self.file

        def is_dir(self, follow_symlinks=True):
            if not follow_symlinks:
                return self.folder
            # Only links and junctions are looked through.
            assert self.leads is not None
            if self.leads == "loop":
                raise OSError(40, "Too many levels of symbolic links")
            return self.leads == "folder"

        def stat(self, follow_symlinks=True):
            assert follow_symlinks is False
            return SimpleNamespace(st_reparse_tag=self.tag)

    kind = walk_module._kind
    monkeypatch.setattr(walk_module, "READ_REPARSE_TAGS", False)
    assert kind(Listed(link=True, leads="file")) == LINK
    assert kind(Listed(link=True, leads="missing")) == LINK
    assert kind(Listed(link=True, leads="loop")) == LINK
    assert kind(Listed(link=True, leads="folder")) == walk_module.FOLDER_LINK
    assert kind(Listed(junction=True, folder=True, leads="folder")) == walk_module.FOLDER_LINK
    assert kind(Listed(junction=True, folder=True, leads="missing")) == LINK
    assert kind(Listed(junction=False, folder=True)) == walk_module.FOLDER
    assert kind(Listed(folder=True, tag=0xA0000003)) == walk_module.FOLDER
    assert kind(Listed(junction=False, file=True)) == FILE
    assert kind(Listed()) == OTHER
    # Python 3.11 on Windows has no is_junction, but each listed entry has its reparse tag.
    monkeypatch.setattr(walk_module, "READ_REPARSE_TAGS", True)
    assert kind(Listed(folder=True, tag=0xA0000003, leads="folder")) == walk_module.FOLDER_LINK
    assert kind(Listed(folder=True, tag=0xA0000003, leads="missing")) == LINK
    # Another tag, such as that of a OneDrive folder, leaves a folder a folder.
    assert kind(Listed(folder=True, tag=0x9000601A)) == walk_module.FOLDER
    assert kind(Listed(folder=True)) == walk_module.FOLDER
    assert kind(Listed(file=True)) == FILE


def test_walk_skips_folders_too_deep_with_one_note(tmp_path, monkeypatch, descriptors):
    root = tmp_path / "src"
    for name in ("top.py", "a/one.py", "a/b/two.py", "a/b/c/three.py", "a/b/c/d/four.py", "a/b2/c2/five.py"):
        write(root, name)
    monkeypatch.setattr(walk_module, "MAX_DEPTH", 2)
    errors, limitations, found, opened = [], [], [], []
    before = open_descriptors()
    for entry in walk(root, set(), errors, limitations):
        found.append(entry.path)
        if before is not None:
            opened.append(open_descriptors() - before)
    assert found == ["top.py", "a/one.py", "a/b/two.py"]
    assert errors == []
    # a/b/c and a/b2/c2 are skipped with everything in them, and noted once.
    assert limitations == ["Skipped folders more than 2 levels deep, such as a/b/c."]
    if before is not None:
        # The root, a and a/b are open at most, one folder for each level.
        assert max(opened) == (3 if descriptors else 0)
    record, found = source_scan(tmp_path, root)
    assert found == ["a/b/two.py", "a/one.py", "top.py"]
    assert record["status"] == "partial" and record["errors"] == []
    assert record["limitations"] == ["Skipped folders more than 2 levels deep, such as a/b/c."]


def test_walk_closes_its_folders_when_stopped_early(tmp_path):
    if not walk_module.DESCRIPTORS or open_descriptors() is None:
        pytest.skip("needs folder descriptors and /proc/self/fd")
    root = tmp_path / "src"
    write(root, "a/b/c/d.py")
    write(root, "a/b/c/e.py")
    before = open_descriptors()
    entries = walk(root, set(), [], [])
    assert next(entries).path == "a/b/c/d.py"
    # The root and the three folders above d.py are open.
    assert open_descriptors() == before + 4
    entries.close()
    assert open_descriptors() == before
    assert [entry.path for entry in walk(root, set(), [], [])] == ["a/b/c/d.py", "a/b/c/e.py"]
    assert open_descriptors() == before


def test_read_at_most_stops_at_the_limit_or_the_end(tmp_path):
    path = tmp_path / "data"
    path.write_bytes(b"x" * 100_000)
    for limit, size in ((0, 0), (1, 1), (65_536, 65_536), (100_000, 100_000), (100_001, 100_000)):
        fd = os.open(path, os.O_RDONLY)
        try:
            assert len(read_at_most(fd, limit)) == size
        finally:
            os.close(fd)


def source_scan(tmp_path, source, evidence=False, **kwargs):
    """Return the scan record and the sorted paths of the findings, or with evidence
    the sorted (path, quoted line) pairs."""
    with Repository(tmp_path / "db" / "store.db") as repository:
        scan_id = run_source_scan(source, repository, **kwargs)
        found = sorted(
            (f["location"]["file_path"], f["evidence"]["source"]) if evidence else f["location"]["file_path"]
            for f in repository.list_findings(scan_id)
        )
        return repository.get_scan(scan_id), found


def test_source_scan_skips_links_and_special_files_with_a_note(tmp_path, descriptors):
    source, outside = tmp_path / "src", tmp_path / "outside"
    write(source, "app.py")
    write(source, "node_modules/lib.js")
    write(outside, "secret.py")
    write(outside, "folder/inner.py")
    (source / "escape.py").symlink_to(outside / "secret.py")
    (source / "linked").symlink_to(outside / "folder", target_is_directory=True)
    # A link to a folder is left out without a note, as before, whatever its name.
    (source / "vendor.js").symlink_to(outside / "folder", target_is_directory=True)
    (source / "notes.txt").symlink_to(outside / "secret.py")
    os.mkfifo(source / "pipe.js")
    record, found = source_scan(tmp_path, source)
    assert found == ["app.py"]
    assert record["status"] == "partial" and record["errors"] == []
    assert record["limitations"] == [
        "Skipped symlink/nonregular source: escape.py",
        "Skipped symlink/nonregular source: pipe.js",
    ]


def test_source_scan_goes_on_past_folders_and_files_it_cannot_read(tmp_path, monkeypatch, descriptors):
    source = tmp_path / "src"
    for name in ("app.py", "locked.py", "data/pg/db.py", "src/server.py", "web/main.js"):
        write(source, name)
    real_open, real_scandir = os.open, os.scandir
    refused = {"locked.py", "data", os.fspath(source / "locked.py"), os.fspath(source / "data")}

    def open_unless_refused(path, flags, *args, **kwargs):
        if os.fspath(path) in refused:
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)

    def scandir_unless_refused(target):
        if target in refused:
            raise PermissionError(13, "Permission denied")
        return real_scandir(target)

    monkeypatch.setattr(os, "open", open_unless_refused)
    monkeypatch.setattr(os, "scandir", scandir_unless_refused)
    record, found = source_scan(tmp_path, source)
    assert found == ["app.py", "src/server.py", "web/main.js"]
    assert record["status"] == "partial" and record["limitations"] == []
    assert record["errors"] == [
        "Cannot analyze locked.py: PermissionError; source detail withheld.",
        "Cannot read directory data: PermissionError.",
    ]
    refused.add(os.fspath(source))
    record, found = source_scan(tmp_path, source)
    assert found == [] and record["status"] == "failed"
    assert record["errors"] == ["Cannot read directory .: PermissionError."]


def test_source_folders_a_user_cannot_read_are_errors(tmp_path):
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
    source = tmp_path / "src"
    for name in (
        "app.py",
        "data/pg/db.py",
        "listed/x.py",
        "listed/inner/y.py",
        "src/server.py",
        "web/main.js",
    ):
        write(source, name)
    # data is like a database volume that a container created for its own user.
    (source / "data").chmod(0o000)
    (source / "listed").chmod(0o644)
    try:
        record, found = source_scan(tmp_path, source)
    finally:
        (source / "data").chmod(0o755)
        (source / "listed").chmod(0o755)
    assert found == ["app.py", "src/server.py", "web/main.js"]
    assert record["status"] == "partial"
    assert record["errors"] == [
        "Cannot read directory data: PermissionError.",
        "Cannot analyze listed/x.py: PermissionError; source detail withheld.",
        "Cannot read directory listed/inner: PermissionError.",
    ]


def test_source_folders_and_files_swapped_for_links_are_not_followed(tmp_path, monkeypatch):
    if not walk_module.DESCRIPTORS:
        pytest.skip("needs folder descriptors")
    source, outside = tmp_path / "src", tmp_path / "outside"
    write(source, "app.py", "x = 1\n")
    write(source, "sub/inside.py", "y = 1\n")
    write(source, "zebra/inside.py", "eval(inside)\n")
    for name in ("app.py", "inside.py"):
        write(outside, name, "eval(outside)\n")
    real_open = os.open
    # A link replaces app.py and sub just before they are opened, and zebra after it
    # was opened, just before its file is.
    swaps = {"app.py": source / "app.py", "sub": source / "sub", "inside.py": source / "zebra"}

    def swap_then_open(path, flags, *args, **kwargs):
        if kwargs.get("dir_fd") is not None and os.fspath(path) in swaps:
            replaced = swaps.pop(os.fspath(path))
            replaced.rename(replaced.with_name(replaced.name + "-moved"))
            if replaced.name == "app.py":
                replaced.symlink_to(outside / "app.py")
            else:
                replaced.symlink_to(outside, target_is_directory=True)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap_then_open)
    record, found = source_scan(tmp_path, source, evidence=True)
    # zebra was opened before the swap, so its file is read from the folder that was listed.
    assert swaps == {} and found == [("zebra/inside.py", "eval(inside)")]
    # The open of a file refuses a link with ELOOP. For a folder Linux answers ENOTDIR, others ELOOP.
    assert record["errors"][0] == "Cannot analyze app.py: OSError; source detail withheld."
    assert record["errors"][1:] in (
        ["Cannot read directory sub: NotADirectoryError."],
        ["Cannot read directory sub: OSError."],
    )
    assert record["status"] == "partial" and record["limitations"] == []


def test_a_source_folder_swapped_for_a_link_after_it_was_listed(tmp_path, monkeypatch, descriptors):
    source, outside = tmp_path / "src", tmp_path / "outside"
    write(source, "app.py")
    write(source, "zebra/inside.py", "eval(inside)\n")
    write(outside, "inside.py", "eval(outside)\n")
    real_listing = walk_module._listing

    def list_then_swap(target, folder, *args):
        listed = real_listing(target, folder, *args)
        if folder == "zebra":
            zebra = source / "zebra"
            zebra.rename(source / "zebra-moved")
            zebra.symlink_to(outside, target_is_directory=True)
        return listed

    monkeypatch.setattr(walk_module, "_listing", list_then_swap)
    record, found = source_scan(tmp_path, source, evidence=True)
    assert record["errors"] == []
    if descriptors:
        # The file is opened through the folder that was listed, now named zebra-moved.
        assert found == [("app.py", "eval(user)"), ("zebra/inside.py", "eval(inside)")]
        assert record["status"] == "completed" and record["limitations"] == []
    else:
        # By path it would be read through the link, so it is skipped.
        assert found == [("app.py", "eval(user)")]
        assert record["status"] == "partial"
        assert record["limitations"] == ["Skipped symlink/nonregular source: zebra/inside.py"]


def test_a_source_file_swapped_for_a_fifo_is_skipped_without_waiting(tmp_path, monkeypatch, descriptors):
    source = tmp_path / "src"
    app = write(source, "app.py")
    write(source, "b.py")
    real_open, results = os.open, []

    def swap_then_open(path, flags, *args, **kwargs):
        if os.fspath(path) in ("app.py", os.fspath(app)) and app.is_file():
            app.unlink()
            os.mkfifo(app)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap_then_open)
    worker = threading.Thread(target=lambda: results.append(source_scan(tmp_path, source)), daemon=True)
    worker.start()
    worker.join(10)
    blocked = worker.is_alive()
    if blocked:
        os.close(real_open(app, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(10)
    assert not blocked
    [(record, found)] = results
    assert found == ["b.py"] and record["status"] == "partial" and record["errors"] == []
    assert record["limitations"] == ["Skipped symlink/nonregular source: app.py"]


def test_source_files_over_the_byte_limit_are_judged_by_what_was_opened(tmp_path, monkeypatch, descriptors):
    source = tmp_path / "src"
    big = write(source, "big.py", "eval(user)\n" * 10)
    grows = write(source, "grows.py")
    write(source, "small.py")
    real_open, real_read, replaced = os.open, sast_module.read_at_most, []

    def open_then_replace(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if os.path.basename(os.fspath(path)) == "big.py" and not replaced:
            # Once big.py is open, a small file takes its name.
            replaced.append(write(source, "big-small.py", "x = 1\n"))
            os.replace(replaced[0], big)
        return fd

    def grow_then_read(fd, limit):
        if os.fstat(fd).st_ino == grows.stat().st_ino:
            with grows.open("a", encoding="utf-8") as stream:
                stream.write("eval(more)\n" * 10)
        return real_read(fd, limit)

    monkeypatch.setattr(os, "open", open_then_replace)
    monkeypatch.setattr(sast_module, "read_at_most", grow_then_read)
    record, found = source_scan(tmp_path, source, max_file_bytes=20)
    assert big.read_text() == "x = 1\n"
    assert found == ["small.py"]
    assert record["status"] == "partial" and record["errors"] == []
    assert record["limitations"] == [
        "Skipped oversized source: big.py",
        "Source grew beyond byte limit: grows.py",
    ]


def test_source_scan_closes_its_folders_also_when_a_limit_stops_it(tmp_path, monkeypatch):
    if not walk_module.DESCRIPTORS or open_descriptors() is None:
        pytest.skip("needs folder descriptors and /proc/self/fd")
    source = tmp_path / "src"
    for name in ("a/b/c/one.py", "a/b/c/two.py", "a/b/three.py", "four.py"):
        write(source, name)
    finished = []
    finish = Repository.finish_scan

    def count_then_finish(self, *args, **kwargs):
        finished.append(open_descriptors())
        return finish(self, *args, **kwargs)

    monkeypatch.setattr(Repository, "finish_scan", count_then_finish)
    with Repository(":memory:") as repository:
        before = open_descriptors()
        # The walk is at a/b/c when the file limit stops it, and at a/b for the byte limit.
        for limit, limitation in (
            ({"max_files": 2}, "Source file count limit reached."),
            ({"max_total_bytes": 20}, "Source total byte limit reached."),
        ):
            record = repository.get_scan(run_source_scan(source, repository, **limit))
            assert record["limitations"] == [limitation]
    assert finished == [before, before]
