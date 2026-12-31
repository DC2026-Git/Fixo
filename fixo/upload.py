"""Read website files that a person added from their own computer, so no hosting login is needed.

A chosen folder or loose files are packed into a ZIP by the browser (see static/app.js); a ready-made ZIP is sent as it
is. Either way one ZIP arrives here.

The ZIP is untrusted: names are checked, links and secret files are skipped, and sizes are counted while
unpacking, so a "zip bomb" stops early.
"""
from __future__ import annotations

import stat
import zipfile
from pathlib import Path, PurePosixPath

from .remote import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, RemoteError, _safe_name, _wanted
from .security import is_sensitive
from .workspace import SKIP_DIRS

MAX_ZIP_BYTES = 200 * 1024 * 1024
MAX_ENTRIES = 100_000


def unpack(fileobj, dest: Path) -> dict:
    """Copy the text/code files into dest. Returns {"files", "skipped"}."""
    try:
        z = zipfile.ZipFile(fileobj)
        entries = z.infolist()
    except (zipfile.BadZipFile, ValueError, OSError):
        raise RemoteError("That file is not a ZIP, or it is damaged.")
    if len(entries) > MAX_ENTRIES:
        raise RemoteError("This ZIP holds too many files. Leave out node_modules and build folders.")
    files = total = skipped = 0
    root = dest.resolve()
    for e in entries:
        if e.is_dir():
            continue
        parts = PurePosixPath(e.filename.replace("\\", "/")).parts
        if any(d in SKIP_DIRS or d == "__MACOSX" for d in parts[:-1]):
            continue
        rel = "/".join(parts)
        if (not parts or not all(_safe_name(p) for p in parts) or stat.S_ISLNK(e.external_attr >> 16)
                or not _wanted(parts[-1]) or is_sensitive(rel) or e.flag_bits & 0x1):
            skipped += 1
            continue
        try:
            with z.open(e) as f:
                data = f.read(MAX_FILE_BYTES + 1)  # never trust the size written in the ZIP
        except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError, ValueError, EOFError):
            skipped += 1
            continue
        except Exception as err:  # zlib / lzma errors differ by format
            raise RemoteError(f"The ZIP could not be read ({type(err).__name__}).")
        if len(data) > MAX_FILE_BYTES:
            skipped += 1
            continue
        files, total = files + 1, total + len(data)
        if files > MAX_FILES or total > MAX_TOTAL_BYTES:
            raise RemoteError("This project is too large to analyse in one go. ZIP only the folder that holds the website's code.")
        target = (dest / rel).resolve()
        if root not in target.parents:
            raise RemoteError("The ZIP holds an unsafe file name.")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        except OSError:  # e.g. a file and a folder with the same name
            skipped += 1
    if files == 0:
        raise RemoteError("No website code files were found in that ZIP.")
    return {"files": files, "skipped": skipped}
