"""Connect to the place a site's files live (SFTP, FTPS or FTP), copy the code down for
analysis, and push back only the changes a human approved.

Covers Hostinger, GoDaddy, Bluehost and AWS servers (EC2, Lightsail). Logins are used for
one job and held in memory only; they are never written to disk or returned by the API.
"""
from __future__ import annotations

import ftplib
import ipaddress
import posixpath
import socket
import stat
from pathlib import Path

from .workspace import SKIP_DIRS, TEXT_EXTS, TEXT_NAMES

MAX_FILES = 3000
MAX_FILE_BYTES = 400_000
MAX_TOTAL_BYTES = 60_000_000
# Large or generated folders that never hold SEO-relevant source.
REMOTE_SKIP_DIRS = SKIP_DIRS | {
    "wp-admin", "wp-includes", "uploads", "upgrade", "backup", "backups", "logs", "log",
    "tmp", "temp", "cgi-bin", "stats", ".well-known", "node_modules", "cache", "wflogs",
}
PROTOCOLS = {"sftp": 22, "ftps": 21, "ftp": 21}


class RemoteError(Exception):
    pass


def check_host(host: str) -> None:
    """Refuse private/loopback/link-local targets so a hosted Fixo can't be used to probe the
    organization's internal network or cloud metadata endpoints."""
    host = (host or "").strip()
    if not host or "/" in host or " " in host:
        raise RemoteError("Enter a valid server address, for example ftp.example.com")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise RemoteError(f"Could not find the server '{host}'. Check the address.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise RemoteError("That address points to a private network, which Fixo does not connect to.")


def _wanted(name: str) -> bool:
    ext = Path(name).suffix.lower()
    return ext in TEXT_EXTS or name in TEXT_NAMES


class _Sftp:
    def __init__(self, host, port, user, password, key_text):
        import io
        import paramiko

        self._sock = paramiko.Transport((host, port))
        self._sock.banner_timeout = 20
        try:
            pkey = None
            if key_text.strip():
                for cls in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey):
                    try:
                        pkey = cls.from_private_key(io.StringIO(key_text))
                        break
                    except Exception:
                        continue
                if pkey is None:
                    raise RemoteError("Could not read that private key.")
            self._sock.connect(username=user, password=password or None, pkey=pkey)
            self.c = paramiko.SFTPClient.from_transport(self._sock)
            self.c.get_channel().settimeout(30)
        except RemoteError:
            raise
        except Exception as e:
            self._sock.close()
            raise RemoteError(f"Could not log in over SFTP: {e}")

    def listdir(self, path):
        return [(a.filename, stat.S_ISDIR(a.st_mode), a.st_size or 0) for a in self.c.listdir_attr(path)]

    def read(self, path):
        with self.c.open(path, "rb") as f:
            return f.read()

    def write(self, path, data: bytes):
        with self.c.open(path, "wb") as f:
            f.write(data)

    def isfile(self, path):
        try:
            return stat.S_ISREG(self.c.stat(path).st_mode)
        except OSError:
            return False

    def mkdirs(self, path):
        parts, cur = path.strip("/").split("/"), "/" if path.startswith("/") else ""
        for p in parts:
            cur = posixpath.join(cur, p) if cur else p
            try:
                self.c.stat(cur)
            except OSError:
                self.c.mkdir(cur)

    def remove(self, path):
        self.c.remove(path)

    def close(self):
        try:
            self.c.close()
        finally:
            self._sock.close()


class _Ftp:
    def __init__(self, host, port, user, password, secure: bool):
        try:
            self.c = ftplib.FTP_TLS(timeout=30) if secure else ftplib.FTP(timeout=30)
            self.c.connect(host, port)
            self.c.login(user, password)
            if secure:
                self.c.prot_p()
        except Exception as e:
            raise RemoteError(f"Could not log in over {'FTPS' if secure else 'FTP'}: {e}")

    def listdir(self, path):
        out = []
        try:
            for name, facts in self.c.mlsd(path, facts=["type", "size"]):
                t = facts.get("type", "")
                if t in ("cdir", "pdir") or name in (".", ".."):
                    continue
                out.append((name, t == "dir", int(facts.get("size", 0) or 0)))
            return out
        except ftplib.error_perm:
            pass
        for name in self.c.nlst(path):  # fallback for servers without MLSD
            name = posixpath.basename(name.rstrip("/"))
            if name in (".", "..", ""):
                continue
            full = posixpath.join(path, name)
            try:
                self.c.cwd(full)
                out.append((name, True, 0))
            except ftplib.error_perm:
                try:
                    out.append((name, False, self.c.size(full) or 0))
                except ftplib.error_perm:
                    out.append((name, False, 0))
        self.c.cwd("/")
        return out

    def read(self, path):
        chunks = []
        self.c.retrbinary(f"RETR {path}", chunks.append)
        return b"".join(chunks)

    def write(self, path, data: bytes):
        import io
        self.c.storbinary(f"STOR {path}", io.BytesIO(data))

    def isfile(self, path):
        try:
            self.c.size(path)
            return True
        except ftplib.all_errors:
            return False

    def mkdirs(self, path):
        cur = "/" if path.startswith("/") else ""
        for p in path.strip("/").split("/"):
            cur = posixpath.join(cur, p) if cur else p
            try:
                self.c.mkd(cur)
            except ftplib.error_perm:
                pass  # already exists

    def remove(self, path):
        self.c.delete(path)

    def close(self):
        try:
            self.c.quit()
        except Exception:
            self.c.close()


class RemoteSite:
    def __init__(self, protocol: str, host: str, user: str, password: str = "", port: int = 0,
                 remote_root: str = "/", private_key: str = ""):
        protocol = (protocol or "sftp").lower()
        if protocol not in PROTOCOLS:
            raise RemoteError("Connection type must be SFTP, FTPS or FTP.")
        if not user:
            raise RemoteError("Enter the username.")
        if not (password or private_key.strip()):
            raise RemoteError("Enter the password (or an SFTP private key).")
        self.protocol, self.host = protocol, host.strip()
        port = int(port or PROTOCOLS[protocol])
        check_host(self.host)
        self.root = "/" + (remote_root or "/").strip().strip("/")
        if protocol == "sftp":
            self.conn = _Sftp(self.host, port, user, password, private_key)
        else:
            self.conn = _Ftp(self.host, port, user, password, secure=(protocol == "ftps"))
        try:
            self.conn.listdir(self.root)
        except Exception as e:
            self.conn.close()
            raise RemoteError(f"Logged in, but could not open the folder '{self.root}': {e}")

    def _full(self, rel: str) -> str:
        return posixpath.normpath(posixpath.join(self.root, rel))

    def pull(self, local_dir: Path) -> dict:
        """Copy the site's text/code files down. Returns counts so the UI can say what was skipped."""
        files = total = skipped = 0
        stack = [""]
        while stack:
            rel_dir = stack.pop()
            for name, is_dir, size in sorted(self.conn.listdir(self._full(rel_dir) if rel_dir else self.root)):
                rel = posixpath.join(rel_dir, name) if rel_dir else name
                if is_dir:
                    if name not in REMOTE_SKIP_DIRS and not (name.startswith(".") and name != ".github"):
                        stack.append(rel)
                    continue
                if not _wanted(name) or size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
                if files >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
                    raise RemoteError(
                        "This site is too large to analyze in one go. Point 'Site folder on the server' "
                        "at the folder that holds the website's code (for example the theme folder).")
                data = self.conn.read(self._full(rel))
                dest = local_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                files += 1
                total += len(data)
        if files == 0:
            raise RemoteError(f"No website code files were found in '{self.root}'. Check the folder path.")
        return {"files": files, "skipped": skipped}

    def push(self, rel: str, data: bytes) -> None:
        full = self._full(rel)
        if not full.startswith(self.root):
            raise RemoteError("Refusing to write outside the site folder.")
        self.conn.mkdirs(posixpath.dirname(full))
        self.conn.write(full, data)

    def remote_text(self, rel: str) -> bytes | None:
        full = self._full(rel)
        return self.conn.read(full) if self.conn.isfile(full) else None

    def delete(self, rel: str) -> None:
        self.conn.remove(self._full(rel))

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
