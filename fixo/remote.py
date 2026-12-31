"""Connect to the place a site's files live (SFTP, FTPS or FTP), copy the code down for
analysis, and push back only the changes a human approved.

Covers Hostinger, GoDaddy, Bluehost and AWS servers (EC2, Lightsail). Logins are used for
one job and held in memory only; they are never written to disk or returned by the API.
"""
from __future__ import annotations

import base64
import ftplib
import hashlib
import ipaddress
import os
import posixpath
import socket
import ssl
import stat
from pathlib import Path

from .security import (CREATABLE_EXTS, CREATABLE_SOURCE_EXTS, EDITABLE_EXTS, EDITABLE_NAMES,
                       is_sensitive)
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


def check_host(host: str) -> str:
    """Refuse private/loopback/link-local/cloud-metadata targets so a hosted Fixo can't be used
    to probe the organization's internal network. Returns the checked IP address; callers
    connect to that exact address, so a DNS answer that changes between the check and the
    connection (DNS rebinding) can't slip a private address through."""
    host = (host or "").strip()
    if not host or len(host) > 253 or any(c in host for c in "/\\ @:?#\0") and not _is_ipv6(host):
        raise RemoteError("Enter a valid server address, for example ftp.example.com")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise RemoteError(f"Could not find the server '{host}'. Check the address.")
    chosen = None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise RemoteError("That address points to a private network, which Fixo does not connect to.")
        chosen = chosen or str(ip)
    if not chosen:
        raise RemoteError(f"Could not find the server '{host}'. Check the address.")
    return chosen


def _is_ipv6(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def _safe_name(name: str) -> bool:
    """A file name from the server's listing must be a plain name, never a path."""
    return bool(name) and name not in (".", "..") and not any(c in name for c in "/\\\0") and len(name) < 256


def _wanted(name: str) -> bool:
    ext = Path(name).suffix.lower()
    return ext in TEXT_EXTS or name in TEXT_NAMES


def fingerprint(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class _Sftp:
    def __init__(self, ip, port, user, password, key_text, expected_fp=""):
        import io
        import paramiko

        try:
            sock = socket.create_connection((ip, port), timeout=20)
        except OSError as e:
            raise RemoteError(f"Could not reach the server on port {port}: {e}")
        self._sock = paramiko.Transport(sock)
        self._sock.banner_timeout = 20
        try:
            self._sock.start_client(timeout=20)
            self.host_key = fingerprint(self._sock.get_remote_server_key())
            if expected_fp and expected_fp.strip().removeprefix("SHA256:").rstrip("=") != self.host_key.removeprefix("SHA256:"):
                raise RemoteError(
                    "The server's identity does not match the fingerprint you entered. Do not continue: "
                    "someone may be intercepting the connection, or the server was rebuilt. Check with the host.")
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
            if pkey is not None:
                self._sock.auth_publickey(user, pkey)
            else:
                self._sock.auth_password(user, password)
            self.c = paramiko.SFTPClient.from_transport(self._sock)
            self.c.get_channel().settimeout(30)
        except RemoteError:
            self._sock.close()
            raise
        except Exception as e:
            self._sock.close()
            raise RemoteError(f"Could not log in over SFTP: {type(e).__name__}")

    def listdir(self, path):
        # Symbolic links are skipped: they could point outside the site folder on the server.
        return [(a.filename, stat.S_ISDIR(a.st_mode), a.st_size or 0) for a in self.c.listdir_attr(path)
                if not stat.S_ISLNK(a.st_mode or 0)]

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


class _VettedFTP(ftplib.FTP):
    """ftplib.FTP that connects to an already-checked IP address. Passive-mode data
    connections go to that same address (Python ignores the address the server suggests)."""
    def connect_ip(self, host, ip, port, timeout):
        self.host, self.port, self.timeout = host, port, timeout
        self.sock = socket.create_connection((ip, port), timeout)
        self.af = self.sock.family
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()
        return self.welcome


class _VettedFTP_TLS(ftplib.FTP_TLS):
    connect_ip = _VettedFTP.connect_ip


class _Ftp:
    def __init__(self, host, ip, port, user, password, secure: bool):
        try:
            if secure:
                ctx = ssl.create_default_context()  # checks the server's certificate and name
                if os.environ.get("FIXO_FTPS_VERIFY", "1") == "0":
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                self.c = _VettedFTP_TLS(context=ctx, timeout=30)
            else:
                self.c = _VettedFTP(timeout=30)
            self.c.trust_server_pasv_ipv4_address = False
            self.c.connect_ip(host, ip, port, 30)
            self.c.login(user, password)
            if secure:
                self.c.prot_p()
        except ssl.SSLError as e:
            raise RemoteError(f"The server's FTPS certificate could not be verified ({e.reason}). Use SFTP instead, "
                              "or ask the host for the correct FTPS server name.")
        except Exception as e:
            msg = str(e).split("\n")[0][:120]
            raise RemoteError(f"Could not log in over {'FTPS' if secure else 'FTP'}: {msg}")

    def listdir(self, path):
        out = []
        try:
            for name, facts in self.c.mlsd(path, facts=["type", "size"]):
                t = facts.get("type", "")
                if t in ("cdir", "pdir") or name in (".", "..") or t.startswith("os.unix=slink"):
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
                 remote_root: str = "/", private_key: str = "", host_key: str = ""):
        protocol = (protocol or "sftp").lower()
        if protocol not in PROTOCOLS:
            raise RemoteError("Connection type must be SFTP, FTPS or FTP.")
        if protocol == "ftp" and os.environ.get("FIXO_ALLOW_PLAIN_FTP") != "1":
            raise RemoteError("Plain FTP sends the password unencrypted, so it is turned off. Use SFTP or FTPS.")
        if not user:
            raise RemoteError("Enter the username.")
        if not (password or private_key.strip()):
            raise RemoteError("Enter the password (or an SFTP private key).")
        self.protocol, self.host = protocol, host.strip()
        port = int(port or PROTOCOLS[protocol])
        if not 1 <= port <= 65535:
            raise RemoteError("Port must be between 1 and 65535.")
        ip = check_host(self.host)
        root = posixpath.normpath("/" + (remote_root or "/").strip().strip("/"))
        if "\0" in root or root.startswith("//"):
            raise RemoteError("Enter a valid site folder, for example /public_html")
        self.root = root
        self.host_key = ""
        if protocol == "sftp":
            self.conn = _Sftp(ip, port, user, password, private_key, host_key)
            self.host_key = self.conn.host_key
        else:
            self.conn = _Ftp(self.host, ip, port, user, password, secure=(protocol == "ftps"))
        try:
            self.conn.listdir(self.root)
        except Exception as e:
            self.conn.close()
            raise RemoteError(f"Logged in, but could not open the folder '{self.root}': {e}")

    def _full(self, rel: str) -> str:
        full = posixpath.normpath(posixpath.join(self.root, rel))
        prefix = self.root.rstrip("/") + "/"
        if full != self.root and not full.startswith(prefix):
            raise RemoteError("Refusing to touch a file outside the site folder.")
        return full

    def pull(self, local_dir: Path) -> dict:
        """Copy the site's text/code files down. Returns counts so the UI can say what was skipped."""
        files = total = skipped = 0
        stack = [""]
        while stack:
            rel_dir = stack.pop()
            for name, is_dir, size in sorted(self.conn.listdir(self._full(rel_dir) if rel_dir else self.root)):
                if not _safe_name(name):
                    skipped += 1
                    continue
                rel = posixpath.join(rel_dir, name) if rel_dir else name
                if is_dir:
                    if name not in REMOTE_SKIP_DIRS and not (name.startswith(".") and name != ".github"):
                        stack.append(rel)
                    continue
                if not _wanted(name) or size > MAX_FILE_BYTES or is_sensitive(rel):
                    skipped += 1
                    continue
                if files >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
                    raise RemoteError(
                        "This site is too large to analyze in one go. Point 'Site folder on the server' "
                        "at the folder that holds the website's code (for example the theme folder).")
                data = self.conn.read(self._full(rel))
                dest = (local_dir / rel).resolve()
                if local_dir.resolve() not in dest.parents:
                    raise RemoteError("The server returned an unsafe file name.")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                files += 1
                total += len(data)
        if files == 0:
            raise RemoteError(f"No website code files were found in '{self.root}'. Check the folder path.")
        return {"files": files, "skipped": skipped}

    def push(self, rel: str, data: bytes) -> None:
        full = self._full(rel)
        name = posixpath.basename(full)
        ext = posixpath.splitext(name)[1].lower()
        if is_sensitive(rel) or not (ext in EDITABLE_EXTS | CREATABLE_EXTS | CREATABLE_SOURCE_EXTS or name in EDITABLE_NAMES):
            raise RemoteError(f"Fixo is not allowed to write {name}.")
        self.conn.mkdirs(posixpath.dirname(full))
        self.conn.write(full, data)

    def remote_text(self, rel: str) -> bytes | None:
        full = self._full(rel)
        return self.conn.read(full) if self.conn.isfile(full) else None

    def delete(self, rel: str) -> None:
        # Only used to undo a file Fixo itself created in this session.
        self.conn.remove(self._full(rel))

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
