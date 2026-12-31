"""Security controls shared by the server, the workspace and the remote connector.

Everything here is deliberately small and dependency-free so it is easy to review:
- team sign-in sessions (memory only, expiring) and brute-force limits
- client IP detection behind the hosting proxy, and an optional IP allowlist
- the write policy: which files Fixo may ever change or create
- the risk scanner that blocks or flags dangerous content in a proposed change
- the audit log (one JSON line per event, never containing secrets)
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
from collections import defaultdict, deque
from pathlib import PurePosixPath

# ---------------------------------------------------------------- settings

def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


MIN_PASSWORD_LENGTH = 12
SESSION_TTL_SECONDS = env_int("FIXO_SESSION_HOURS", 8) * 3600       # absolute lifetime
SESSION_IDLE_SECONDS = env_int("FIXO_SESSION_IDLE_MINUTES", 60) * 60  # signed out after inactivity
LOGIN_MAX_FAILURES = env_int("FIXO_LOGIN_MAX_FAILURES", 5)          # per IP ...
LOGIN_WINDOW_SECONDS = 15 * 60                                      # ... per 15 minutes
LOGIN_GLOBAL_MAX_FAILURES = env_int("FIXO_LOGIN_GLOBAL_MAX_FAILURES", 50)  # all IPs, per 15 min
JOBS_PER_HOUR = env_int("FIXO_JOBS_PER_HOUR", 20)                   # per signed-in session
MAX_JOBS_PER_SESSION = 3                                            # open at the same time


def read_only_mode() -> bool:
    return os.environ.get("FIXO_READ_ONLY", "") == "1"


# ---------------------------------------------------------------- audit log

class _StdoutHandler(logging.Handler):
    def emit(self, record):
        print(self.format(record), file=sys.stdout, flush=True)


_audit = logging.getLogger("fixo.audit")
if not _audit.handlers:
    _h = _StdoutHandler()
    _h.setFormatter(logging.Formatter("%(message)s"))
    _audit.addHandler(_h)
    _audit.setLevel(logging.INFO)
    _audit.propagate = False
    if os.environ.get("FIXO_AUDIT_LOG"):
        _f = logging.FileHandler(os.environ["FIXO_AUDIT_LOG"])
        _f.setFormatter(logging.Formatter("%(message)s"))
        _audit.addHandler(_f)

# Keys that must never appear in a log line, whatever a caller passes.
_SECRET_KEYS = {"password", "private_key", "key", "token", "secret", "authorization", "cookie", "api_key"}


def audit(event: str, **fields) -> dict:
    """Write one audit line to stdout (the hosting dashboard keeps these) and optionally a file."""
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    for k, v in fields.items():
        if k.lower() in _SECRET_KEYS:
            continue
        if isinstance(v, str):
            v = v.replace("\n", " ").replace("\r", " ")[:300]
        rec[k] = v
    _audit.info("FIXO_AUDIT " + json.dumps(rec, ensure_ascii=False, default=str))
    return rec


def sha256(data: bytes | None) -> str:
    return "none" if data is None else hashlib.sha256(data).hexdigest()[:16]


# ---------------------------------------------------------------- client IP / allowlist

def client_ip(scope_client_host: str | None, forwarded_for: str | None) -> str:
    """The real visitor IP. Hosting platforms (Render, Cloud Run, Fly...) put the visitor IP
    in X-Forwarded-For and append their own hops. Only the entry added by our trusted proxy is
    believed; anything earlier in the header could be typed by the visitor."""
    hops = env_int("FIXO_TRUSTED_PROXY_HOPS", 1 if os.environ.get("PORT") else 0)
    if hops > 0 and forwarded_for:
        parts = [p.strip() for p in forwarded_for.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return scope_client_host or "unknown"


def ip_allowed(ip: str) -> bool:
    raw = os.environ.get("FIXO_ALLOWED_IPS", "").strip()
    if not raw:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for item in raw.replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if addr in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


# ---------------------------------------------------------------- rate limiting

class SlidingWindow:
    """Counts events per key within a time window."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.events: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def _trim(self, key: str, now: float) -> deque:
        q = self.events[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        with self.lock:
            return len(self._trim(key, time.time())) >= self.limit

    def hit(self, key: str) -> None:
        with self.lock:
            self._trim(key, time.time()).append(time.time())

    def reset(self, key: str) -> None:
        with self.lock:
            self.events.pop(key, None)

    def retry_after(self, key: str) -> int:
        with self.lock:
            q = self._trim(key, time.time())
            return int(self.window - (time.time() - q[0])) + 1 if q else 0


LOGIN_FAILS = SlidingWindow(LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS)
LOGIN_FAILS_GLOBAL = SlidingWindow(LOGIN_GLOBAL_MAX_FAILURES, LOGIN_WINDOW_SECONDS)
JOB_STARTS = SlidingWindow(JOBS_PER_HOUR, 3600)


# ---------------------------------------------------------------- sessions

class Sessions:
    """Signed-in browser sessions, held in memory only. A restart signs everyone out."""

    def __init__(self):
        self.items: dict[str, dict] = {}
        self.lock = threading.Lock()

    def create(self, name: str, ip: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            self.items[_hash(token)] = {"sid": secrets.token_hex(6), "name": name, "ip": ip,
                                        "created": now, "seen": now}
        return token

    def get(self, token: str | None) -> dict | None:
        if not token:
            return None
        now = time.time()
        with self.lock:
            s = self.items.get(_hash(token))
            if not s:
                return None
            if now - s["created"] > SESSION_TTL_SECONDS or now - s["seen"] > SESSION_IDLE_SECONDS:
                del self.items[_hash(token)]
                return None
            s["seen"] = now
            return s

    def end(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self.lock:
            return self.items.pop(_hash(token), None)

    def purge(self) -> None:
        now = time.time()
        with self.lock:
            for k, s in list(self.items.items()):
                if now - s["created"] > SESSION_TTL_SECONDS or now - s["seen"] > SESSION_IDLE_SECONDS:
                    del self.items[k]


def _hash(token: str) -> str:
    # Only a hash of the cookie value is kept, so a memory dump does not reveal live cookies.
    return hashlib.sha256(token.encode()).hexdigest()


def check_password(supplied: str, expected: str) -> bool:
    a = hashlib.sha256(supplied.encode("utf-8", "replace")).digest()
    b = hashlib.sha256(expected.encode("utf-8", "replace")).digest()
    return secrets.compare_digest(a, b)


# ---------------------------------------------------------------- write policy

# Files Fixo may ever change. SEO lives in templates, markup, styles, robots/sitemaps and
# redirect rules. Anything else (application code in other languages, server config,
# credentials) is off limits even if a human clicks Yes.
EDITABLE_EXTS = {
    ".html", ".htm", ".php", ".phtml", ".tpl", ".twig", ".liquid", ".hbs", ".handlebars", ".njk",
    ".ejs", ".pug", ".erb", ".jinja", ".j2", ".vue", ".svelte", ".astro", ".jsx", ".tsx", ".js",
    ".ts", ".mjs", ".css", ".scss", ".sass", ".less", ".json", ".xml", ".txt", ".md", ".mdx",
    ".webmanifest", ".mts", ".cjs", ".xhtml", ".shtml", ".markdown", ".latte", ".mustache", ".haml", ".slim",
    ".cshtml", ".razor", ".aspx", ".ascx", ".master", ".jsp", ".jspx", ".ftl", ".gohtml", ".tmpl", ".heex",
    ".eex", ".marko",
}
EDITABLE_NAMES = {".htaccess", "robots.txt", "_redirects", "_headers"}
# New files Fixo may create: passive formats ...
CREATABLE_EXTS = {".txt", ".xml", ".html", ".htm", ".json", ".webmanifest", ".md"}
# ... and page source for JavaScript projects. A web server never runs these directly: they do nothing
# until the project is built and deployed. They always need their own confirmed Yes.
CREATABLE_SOURCE_EXTS = {".jsx", ".tsx", ".vue", ".svelte", ".astro", ".mdx"}
CREATABLE_SOURCE_NAMES = {"sitemap.ts", "sitemap.js", "robots.ts", "robots.js"}  # Next.js conventions
# Package manifests and build settings decide what code gets installed and run, so they are never changed.
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "composer.json", "composer.lock", "tsconfig.json",
    "vercel.json", "netlify.toml", "firebase.json", "bower.json", "deno.json", "turbo.json", "nx.json", "angular.json",
}
# Never downloaded, never shown to the AI, never changed.
SENSITIVE_NAMES = {
    "wp-config.php", "wp-config-sample.php", ".env", ".htpasswd", ".user.ini", "php.ini",
    "database.php", "settings.php", "configuration.php", "local.xml", "env.php", "secrets.json",
    "credentials.json", "id_rsa", "id_ed25519", "web.config", "auth.json", ".npmrc", ".pgpass",
}
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".sql", ".sqlite", ".db", ".bak", ".old", ".orig", ".log")
MAX_REPLACE_BYTES = 30_000
MAX_CREATE_BYTES = 200_000


def is_sensitive(rel: str) -> bool:
    name = PurePosixPath(rel).name.lower()
    return (name in SENSITIVE_NAMES or name.startswith(".env") or name.endswith(SENSITIVE_SUFFIXES)
            or "wp-config" in name)


def write_refusal(rel: str, action: str, content: str) -> str | None:
    """Return a reason if this file may not be written, else None."""
    p = PurePosixPath(rel)
    name, ext = p.name, p.suffix.lower()
    if is_sensitive(rel):
        return f"{rel} holds passwords or server settings, so Fixo never changes it"
    if name.lower() in MANIFEST_NAMES:
        return f"{name} controls what code is installed or run, so a developer must change it"
    if any(part.lower() in {".github", ".circleci"} for part in p.parts):
        return "build and deployment settings are off limits"
    if action == "create":
        if ext not in CREATABLE_EXTS | CREATABLE_SOURCE_EXTS and name not in CREATABLE_SOURCE_NAMES:
            return (f"Fixo only creates page files ({', '.join(sorted(CREATABLE_EXTS | CREATABLE_SOURCE_EXTS))}); "
                    f"a new {ext or name} file must be added by a developer")
        if len(content.encode()) > MAX_CREATE_BYTES:
            return "the new file is too large"
    else:
        if ext not in EDITABLE_EXTS and name not in EDITABLE_NAMES:
            return f"{ext or name} files are outside what Fixo is allowed to change"
        if len(content.encode()) > MAX_REPLACE_BYTES:
            return "the change is too large for one fix; split it up"
    return None


# ---------------------------------------------------------------- risk scanner

# Content that no SEO fix needs. A proposal that ADDS any of these is refused outright.
_BLOCK = [
    (r"\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(", "runs server commands or code"),
    (r"\bbase64_decode\s*\(|\bgzinflate\s*\(|\bstr_rot13\s*\(|\bgzuncompress\s*\(", "hides code (obfuscation)"),
    (r"\b(file_put_contents|fwrite|fopen|move_uploaded_file|unlink|chmod|curl_exec|fsockopen|create_function)\s*\(", "writes files or opens network connections on the server"),
    (r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[", "reads raw visitor input on the server"),
    (r"\b(include|require)(_once)?\s*\(?\s*['\"]?(https?|ftp|php|data)://", "loads code from another site"),
    (r"preg_replace\s*\(\s*['\"].*/e['\"]", "runs code through a regex"),
    (r"(?i)\b(auto_prepend_file|auto_append_file|php_value|php_flag|SetHandler|AddHandler|AddType\s+application/x-httpd)", "changes how the server runs code"),
    (r"\bchild_process\b|\bprocess\.env\b|\bimport\.meta\.env\b|require\s*\(\s*['\"](node:)?(fs|net|http|https|vm|os)['\"]|from\s+['\"](node:)?(fs|net|http|https|vm|os)(/promises)?['\"]", "reaches the server's files, network or secret settings from JavaScript"),
    (r"\bRuntime\.getRuntime\b|\bProcessBuilder\b|\bProcess\.Start\b|\bSystem\.IO\b|\bjava\.io\b|\bSqlCommand\b|\bRequest\.(QueryString|Form|Cookies)\b|\brequest\.getParameter\b", "runs commands, opens files or reads raw visitor input on the server"),
    (r"%x[({\[]|\bos\.system\b|\bsubprocess\b|\b__import__\b|\bIO\.popen\b|\bFile\.(open|write|read)\b", "runs commands or opens files on the server"),
    (r"(?i)\bnew\s+Function\s*\(|\bdocument\.write\s*\(|\batob\s*\(|String\.fromCharCode\s*\(", "hides or injects browser code"),
]
_BLOCK = [(re.compile(p, re.IGNORECASE | re.DOTALL), why) for p, why in _BLOCK if why]
_PHP_BACKTICK = re.compile(r"`[^`\n]*\$[^`\n]*`")  # PHP's backtick operator runs shell commands

# Content an SEO fix might legitimately add, but which a person must look at closely.
_WARN = [
    (r"(?i)<script\b[^>]*\bsrc\s*=", "adds a script loaded from a file or another site"),
    (r"(?i)<script\b(?![^>]*application/ld\+json)", "adds JavaScript code"),
    (r"(?i)<iframe\b", "adds an embedded frame"),
    (r"(?i)\bon(load|error|click|mouseover|focus)\s*=", "adds an inline JavaScript handler"),
    (r"(?i)javascript\s*:", "adds a javascript: link"),
    (r"(?i)<form\b|<input\b[^>]*type\s*=\s*['\"]?password", "adds a form"),
    (r"(?i)<meta[^>]+http-equiv\s*=\s*['\"]?refresh", "adds an automatic redirect"),
    (r"(?i)\b(window|document)\.location|location\.(href|replace)", "redirects visitors with JavaScript"),
    (r"(?i)^\s*(RewriteRule|Redirect|RedirectMatch|RewriteCond)\b", "changes redirect rules"),
    (r"(?i)^\s*(Disallow:\s*/\s*$|Noindex)", "can hide the whole site from search engines"),
    (r"(?i)<meta[^>]+name\s*=\s*['\"]?robots['\"]?[^>]+noindex", "tells search engines not to index the page"),
]
_WARN += [
    (r"\{!!", "prints a value without escaping it"),
    (r"@php\b|@\{|<%(?![=#-]|--)", "adds server-side template code"),
    (r"\bdangerouslySetInnerHTML\b(?!\s*=\s*\{\{\s*__html:\s*JSON\.stringify)|\bv-html\b|\{@html\b|\bset:html\b|\binnerHTML\b", "inserts raw HTML"),
    (r"\bfetch\s*\(|\bXMLHttpRequest\b|\baxios\b|\bsendBeacon\b", "sends or loads data over the network"),
    (r"(?i)\bnoindex\b|\bindex\s*:\s*false\b", "can hide pages from search engines"),
    (r"(?i)\bredirects\b|\bpermanentRedirect\s*\(|\bredirect\s*\(", "changes redirects"),
]
_WARN = [(re.compile(p, re.MULTILINE), why) for p, why in _WARN]

# Imports that ship with the framework itself. Anything else may not be installed and would break the build.
_IMPORT = re.compile(r"""(?m)^\s*import\b[^'"\n]*['"]([^'"\n]+)['"]""")
_SAFE_IMPORT = re.compile(r"^(\.{1,2}/|[@~]/|next(/|$)|react$|gatsby$|astro:|\$app/|#)")
_BRACKET_EXTS = {".php", ".phtml", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".vue", ".svelte", ".astro",
                 ".css", ".scss", ".less", ".cshtml", ".razor", ".twig", ".liquid"}

_URL = re.compile(r"(?i)\b(?:https?:)?//([a-z0-9.-]+\.[a-z]{2,})")


def _more(rx: re.Pattern, before: str, after: str) -> bool:
    """True if the change adds at least one new match (existing site code is not held against it)."""
    return len(rx.findall(after)) > len(rx.findall(before))


def _balance(text: str) -> tuple:
    return tuple(text.count(a) - text.count(b) for a, b in ("()", "{}", "[]"))


def scan_change(rel: str, before: str, after: str, site_domains: set[str] | None = None, kind: str = "technical") -> dict:
    """Classify a proposed change: {"level": "ok"|"review"|"blocked", "reasons": [...]}."""
    reasons_block, reasons_warn = [], []
    for rx, why in _BLOCK:
        if _more(rx, before, after):
            reasons_block.append(why)
    ext = PurePosixPath(rel).suffix.lower()
    if kind == "content":
        reasons_warn.append("changes wording that visitors read: check that every fact, name and number is true")
    if not before and (ext in CREATABLE_SOURCE_EXTS or PurePosixPath(rel).name in CREATABLE_SOURCE_NAMES):
        reasons_warn.append("adds a new page or component to the project")
    new_imports = sorted({m for m in _IMPORT.findall(after) if m not in _IMPORT.findall(before) and not _SAFE_IMPORT.match(m)})
    if new_imports:
        reasons_warn.append("uses a package that must already be installed: " + ", ".join(new_imports[:5]))
    if before and ext in _BRACKET_EXTS and _balance(before) != _balance(after):
        reasons_warn.append("leaves the brackets in the file uneven, which can break the page")
    if PurePosixPath(rel).name.startswith(("next.config.", "nuxt.config.", "vite.config.", "gatsby-config.", "gatsby-node.",
                                           "astro.config.", "svelte.config.", "webpack.config.", "remix.config.")):
        reasons_warn.append("changes the project's build settings (test the build before deploying)")
    if ext in {".php", ".phtml"} and _more(_PHP_BACKTICK, before, after):
        reasons_block.append("runs shell commands")
    # New server-side code is never an SEO need, except small template tags that print a value.
    old_chunks = re.findall(r"<\?(?:php|=)?(.*?)(?:\?>|$)", before, re.IGNORECASE | re.DOTALL)
    new_chunks = re.findall(r"<\?(?:php|=)?(.*?)(?:\?>|$)", after, re.IGNORECASE | re.DOTALL)
    for chunk in new_chunks:
        if chunk in old_chunks:
            old_chunks.remove(chunk)
            continue
        if not re.fullmatch(r"\s*(echo\s+)?(esc_\w+|the_\w+|bloginfo|get_\w+|wp_\w+|home_url|site_url|__|_e|\$[a-z_]+)[^;]{0,160};?\s*", chunk, re.IGNORECASE):
            reasons_warn.append("adds server-side PHP code")
            break
    for rx, why in _WARN:
        if _more(rx, before, after):
            reasons_warn.append(why)
    known = {d.lower().removeprefix("www.") for d in (site_domains or set())}
    known |= {d.lower().removeprefix("www.") for d in _URL.findall(before)}  # already referenced
    trusted = {"schema.org", "w3.org", "ogp.me", "fonts.googleapis.com", "fonts.gstatic.com"}
    foreign = sorted({d.lower() for d in _URL.findall(after)
                      if d.lower().removeprefix("www.") not in known | trusted})
    if foreign:
        reasons_warn.append("links to a new outside site: " + ", ".join(foreign[:5]))
    if PurePosixPath(rel).name == ".htaccess":
        reasons_warn.append("changes the server's .htaccess rules (a mistake here can take the site down)")
    if reasons_block:
        return {"level": "blocked", "reasons": sorted(set(reasons_block))}
    if reasons_warn:
        return {"level": "review", "reasons": list(dict.fromkeys(reasons_warn))}
    return {"level": "ok", "reasons": []}
