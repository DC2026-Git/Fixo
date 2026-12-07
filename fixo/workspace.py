"""Safe, read-mostly access to the website's code folder.

Every path the agent touches goes through `Workspace.resolve`, which refuses
anything outside the project root. The agent can only *read* here; writing
happens in `apply_proposal`, which runs only after a human says "Yes".
"""
from __future__ import annotations

import difflib
import fnmatch
import os
import re
import shutil
import time
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "vendor", ".next", ".nuxt", "dist", "build", ".cache",
    "__pycache__", ".venv", "venv", ".idea", ".vscode", ".fixo", "coverage",
}
TEXT_EXTS = {
    ".html", ".htm", ".php", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro",
    ".css", ".scss", ".sass", ".less", ".json", ".xml", ".txt", ".md", ".mdx", ".yml",
    ".yaml", ".toml", ".py", ".rb", ".erb", ".liquid", ".twig", ".hbs", ".handlebars",
    ".njk", ".ejs", ".pug", ".jinja", ".j2", ".cshtml", ".razor", ".aspx", ".jsp", ".go",
    ".java", ".kt", ".cs", ".env.example", ".htaccess", ".conf", ".ini", ".svg", ".webmanifest",
}
TEXT_NAMES = {".htaccess", "robots.txt", "Dockerfile", "_redirects", "_headers", "nginx.conf", "web.config"}
MAX_READ_BYTES = 400_000
MAX_LINES_PER_READ = 400


class WorkspaceError(Exception):
    pass


def is_text_file(p: Path) -> bool:
    return p.suffix.lower() in TEXT_EXTS or p.name in TEXT_NAMES


class Workspace:
    def __init__(self, root: str | os.PathLike):
        self.root = Path(root).expanduser().resolve()
        if not self.root.is_dir():
            raise WorkspaceError(f"Folder not found: {self.root}")

    # ---------- paths ----------
    def resolve(self, rel: str) -> Path:
        rel = (rel or ".").strip().lstrip("/\\") or "."
        p = (self.root / rel).resolve()
        if p != self.root and self.root not in p.parents:
            raise WorkspaceError(f"Path is outside the project folder: {rel}")
        if any(part in {".git", ".fixo"} for part in p.relative_to(self.root).parts):
            raise WorkspaceError(f"Path is not allowed: {rel}")
        return p

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    def iter_files(self, start: Path | None = None):
        start = start or self.root
        for dirpath, dirnames, filenames in os.walk(start):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in SKIP_DIRS and (not d.startswith(".") or d in {".well-known", ".github"})
            )
            for f in sorted(filenames):
                yield Path(dirpath) / f

    # ---------- agent tools (read only) ----------
    def list_files(self, path: str = ".", pattern: str = "") -> str:
        start = self.resolve(path)
        if start.is_file():
            return self.rel(start)
        out = []
        for f in self.iter_files(start):
            r = self.rel(f)
            if pattern and not (fnmatch.fnmatch(r, pattern) or fnmatch.fnmatch(f.name, pattern)):
                continue
            try:
                size = f.stat().st_size
            except OSError:
                continue
            out.append(f"{r}  ({size:,} bytes)")
            if len(out) >= 600:
                out.append("... (truncated; narrow with path or pattern)")
                break
        return "\n".join(out) or "(no files matched)"

    def search_code(self, query: str, is_regex: bool = False, file_glob: str = "") -> str:
        if not query:
            raise WorkspaceError("query is empty")
        try:
            rx = re.compile(query if is_regex else re.escape(query), re.IGNORECASE)
        except re.error as e:
            raise WorkspaceError(f"Bad regex: {e}")
        hits = []
        for f in self.iter_files():
            if not is_text_file(f):
                continue
            r = self.rel(f)
            if file_glob and not (fnmatch.fnmatch(r, file_glob) or fnmatch.fnmatch(f.name, file_glob)):
                continue
            try:
                if f.stat().st_size > MAX_READ_BYTES:
                    continue
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{r}:{i}: {line.strip()[:240]}")
                    if len(hits) >= 150:
                        return "\n".join(hits) + "\n... (truncated; refine the query)"
        return "\n".join(hits) or "(no matches)"

    def read_file(self, path: str, start_line: int = 1, end_line: int = 0) -> str:
        p = self.resolve(path)
        if not p.is_file():
            raise WorkspaceError(f"Not a file: {path}")
        if p.stat().st_size > MAX_READ_BYTES:
            raise WorkspaceError(f"File too large to read ({p.stat().st_size:,} bytes)")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, start_line or 1)
        end = end_line if end_line and end_line >= start else start + MAX_LINES_PER_READ - 1
        end = min(end, start + MAX_LINES_PER_READ - 1, len(lines))
        body = "\n".join(f"{n:>5} | {lines[n - 1]}" for n in range(start, end + 1))
        more = f"\n... ({len(lines) - end} more lines; read again with start_line={end + 1})" if end < len(lines) else ""
        return f"{self.rel(p)} (lines {start}-{end} of {len(lines)})\n{body}{more}"

    # ---------- proposals ----------
    def check_proposal(self, action: str, path: str, find: str, replace: str) -> tuple[str, str, str]:
        """Validate a proposed change and return (rel_path, before, after). Raises on problems."""
        p = self.resolve(path)
        if action == "create":
            if p.exists():
                raise WorkspaceError(f"{path} already exists; use action 'edit' with an exact 'find' snippet instead.")
            return self.rel(p), "", replace
        if action != "edit":
            raise WorkspaceError("action must be 'edit' or 'create'")
        if not p.is_file():
            raise WorkspaceError(f"File not found: {path}")
        before = p.read_text(encoding="utf-8", errors="strict")
        if not find:
            raise WorkspaceError("'find' must be an exact snippet copied from the file")
        count = before.count(find)
        if count == 0:
            raise WorkspaceError(
                "The 'find' snippet was not found exactly in the file. Re-read the file and copy the snippet "
                "character for character (whitespace and indentation included)."
            )
        if count > 1:
            raise WorkspaceError(f"The 'find' snippet appears {count} times; include more surrounding lines so it is unique.")
        return self.rel(p), before, before.replace(find, replace, 1)


def unified_diff(rel_path: str, before: str, after: str) -> str:
    return "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True),
        fromfile=f"a/{rel_path}" if before else "/dev/null", tofile=f"b/{rel_path}", n=3,
    ))


def apply_proposal(ws: Workspace, prop: dict, backup_dir: Path) -> str:
    """Apply one approved proposal. Re-validates against the current file, so a file
    changed since the proposal was made is refused instead of being overwritten."""
    rel, before, after = ws.check_proposal(prop["action"], prop["file"], prop["find"], prop["replace"])
    target = ws.resolve(rel)
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = backup_dir / f"{prop['id']}-{stamp}-{rel.replace('/', '__')}"
    if prop["action"] == "edit":
        shutil.copy2(target, backup)
    else:
        backup.write_text("", encoding="utf-8")  # marker: file did not exist
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(after, encoding="utf-8")
    return str(backup)


def undo_proposal(ws: Workspace, prop: dict) -> None:
    target = ws.resolve(prop["file"])
    backup = Path(prop["backup"])
    if prop["action"] == "create":
        if target.exists():
            target.unlink()
    else:
        shutil.copy2(backup, target)
