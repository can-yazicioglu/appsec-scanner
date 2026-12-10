"""Walk a folder without following symbolic links.

Each folder is opened through the descriptor of the folder above it, and each file
through the descriptor of its folder, so a folder or file swapped for a link during a
walk cannot lead outside the walked folder. Where Python cannot open a file through a
folder descriptor, as on Windows, folders are listed and files opened by path, and
links and junctions are recognized only when their folder is listed.
"""

import os
from dataclasses import dataclass

from .models import display_path

# Where the system has these flags, an open never follows a final link and never
# waits for a FIFO writer. Windows reads a file as bytes only with O_BINARY.
FILE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
)
DIRECTORY_FLAGS = FILE_FLAGS | getattr(os, "O_DIRECTORY", 0)
DESCRIPTORS = os.open in os.supports_dir_fd and os.scandir in os.supports_fd
# Python 3.11 has no DirEntry.is_junction. On Windows a listed entry carries its
# reparse tag, which later versions compare with IO_REPARSE_TAG_MOUNT_POINT.
READ_REPARSE_TAGS = os.name == "nt"
JUNCTION_TAG = 0xA0000003
# The walk keeps each folder above the current one open. Stopping 100 levels down
# keeps it well within the 256 open files that macOS allows by default.
MAX_DEPTH = 100

FILE, LINK, OTHER = "file", "link", "other"
FOLDER, FOLDER_LINK = "folder", "folder link"


@dataclass(frozen=True)
class Entry:
    """A file that walk found.

    path is its path below the walked folder, joined with "/". kind is FILE for a
    regular file, LINK for a symbolic link or junction that does not lead to a folder,
    and OTHER for anything else that is no folder, such as a FIFO, a socket or a
    device. name is the file's name in the open folder dir_fd, or its whole path when
    dir_fd is None. The folder stays open only until the walk moves on.
    """

    path: str
    kind: str
    name: str
    dir_fd: int | None = None

    def open(self):
        """Open the file for reading with FILE_FLAGS."""
        return os.open(self.name, FILE_FLAGS, dir_fd=self.dir_fd)


def read_at_most(fd, limit):
    """Read up to limit bytes from an open file, fewer only at its end."""
    chunks, size = [], 0
    while size < limit:
        chunk = os.read(fd, limit - size)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def _join(folder, name):
    return f"{folder}/{name}" if folder else name


def _is_junction(entry):
    if hasattr(entry, "is_junction"):
        return entry.is_junction()
    return READ_REPARSE_TAGS and entry.stat(follow_symlinks=False).st_reparse_tag == JUNCTION_TAG


def _kind(entry):
    """Return the kind of a listed entry."""
    if entry.is_symlink() or _is_junction(entry):
        # As os.walk does, a link is looked through with a stat to tell a link to a
        # folder from other links. Nothing it leads to is opened.
        try:
            return FOLDER_LINK if entry.is_dir() else LINK
        except OSError:
            return LINK
    if entry.is_file(follow_symlinks=False):
        return FILE
    return FOLDER if entry.is_dir(follow_symlinks=False) else OTHER


def _listing(target, folder, ignore, errors):
    """Return the sorted (name, kind) pairs of the files and the sorted names of the
    subfolders of a folder, given as an open descriptor or a path. Links to folders
    are left out."""
    files, folders = [], []
    try:
        with os.scandir(target) as entries:
            for entry in entries:
                try:
                    kind = _kind(entry)
                except OSError as error:
                    name = display_path(_join(folder, entry.name))
                    errors.append(f"Cannot read {name}: {type(error).__name__}.")
                    continue
                if kind == FOLDER:
                    if entry.name not in ignore:
                        folders.append(entry.name)
                elif kind != FOLDER_LINK:
                    files.append((entry.name, kind))
    except OSError as error:
        errors.append(f"Cannot read directory {display_path(folder or '.')}: {type(error).__name__}.")
    return sorted(files), sorted(folders)


def walk(root, ignore, errors, limitations):
    """Yield an Entry for each file under the folder root.

    Files come in name order, the files of a folder before its subfolders.
    Subfolders named in ignore and links to folders are skipped, and so are folders
    more than MAX_DEPTH levels below root, with one note in limitations. A folder that
    cannot be opened or listed, and an entry whose kind cannot be read, add an error
    to errors, and the walk goes on with the rest.
    """
    descriptors = DESCRIPTORS
    try:
        top = os.open(root, DIRECTORY_FLAGS) if descriptors else os.fspath(root)
    except OSError as error:
        errors.append(f"Cannot read directory .: {type(error).__name__}.")
        return
    stack, too_deep = [[top, "", None]], False
    try:
        while stack:
            frame = stack[-1]
            target, folder, folders = frame
            if folders is None:
                files, names = _listing(target, folder, ignore, errors)
                frame[2] = iter(names)
                for name, kind in files:
                    if descriptors:
                        yield Entry(_join(folder, name), kind, name, target)
                    else:
                        yield Entry(_join(folder, name), kind, os.path.join(target, name))
                continue
            name = next(folders, None)
            if name is None:
                stack.pop()
                if descriptors:
                    os.close(target)
                continue
            path = _join(folder, name)
            # The root is level 0, so this subfolder is at level len(stack).
            if len(stack) > MAX_DEPTH:
                if not too_deep:
                    too_deep = True
                    shown = display_path(path)
                    limitations.append(f"Skipped folders more than {MAX_DEPTH} levels deep, such as {shown}.")
                continue
            if not descriptors:
                stack.append([os.path.join(target, name), path, None])
                continue
            try:
                child = os.open(name, DIRECTORY_FLAGS, dir_fd=target)
            except OSError as error:
                errors.append(f"Cannot read directory {display_path(path)}: {type(error).__name__}.")
                continue
            stack.append([child, path, None])
    finally:
        if descriptors:
            for target, _, _ in stack:
                os.close(target)
