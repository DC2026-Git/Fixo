"""Fixo web app: a simple front end + JSON API.

Flow: sign in -> say where the site is (hosting login over SFTP / FTPS, a ZIP of the source code, or just
its web address) -> give the audit (PDF, text file, pasted text, plain English, or nothing) -> the research
pass plans content, authority and local work -> the code pass proposes fixes -> a human clicks Yes or No on
each -> only approved fixes are uploaded (or put in the ZIP to download), with the original kept for Undo.

Hosted use: set FIXO_PASSWORD (team password, 12+ characters) and ANTHROPIC_API_KEY.
Local/dev use on one's own computer: set FIXO_ALLOW_LOCAL=1 to also allow a local folder.
See SECURITY.md for the threat model and every safety control.
"""
from __future__ import annotations

import io
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import security as sec
from .agent import AREAS, FixoAgent
from .remote import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, RemoteError, RemoteSite
from .research import ResearchAgent, web_allowed
from .security import audit, sha256
from .stacks import detect
from .upload import MAX_ZIP_BYTES, unpack
from .workspace import SKIP_DIRS, TEXT_EXTS, TEXT_NAMES, Workspace, WorkspaceError, apply_proposal, undo_proposal

STATIC = Path(__file__).parent / "static"
MAX_PDF_BYTES = 30 * 1024 * 1024
MAX_TEXT_CHARS = 300_000
AUDIT_TEXT_EXTS = {".txt", ".csv", ".tsv", ".md", ".json", ".xml", ".html", ".htm"}
_WEBSITE = re.compile(r"(?i)^https?://((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})(?:/[^\s<>\"']*)?$")
JOB_TTL_SECONDS = sec.env_int("FIXO_JOB_TTL_MINUTES", 120) * 60
MAX_JOBS = 50
COOKIE = "fixo_session"
PUBLIC_PATHS = {"/login", "/healthz"}

app = FastAPI(title="Fixo", docs_url=None, redoc_url=None, openapi_url=None)
JOBS: dict[str, dict] = {}
LOCK = threading.RLock()
SESSIONS = sec.Sessions()
LOCAL_SESSION = {"sid": "local", "name": "local user", "ip": "127.0.0.1"}

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'; object-src 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # not "no-referrer": that makes browsers send "Origin: null" on the sign-in form, which _same_origin refuses
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def hosted() -> bool:
    return bool(os.environ.get("FIXO_PASSWORD"))


# ---------------------------------------------------------------- background clean-up
_sweeper_started = False


def _sweeper() -> None:
    while True:
        time.sleep(60)
        try:
            _purge_expired()
            SESSIONS.purge()
        except Exception:
            pass


def _start_sweeper() -> None:
    global _sweeper_started
    if not _sweeper_started:
        _sweeper_started = True
        threading.Thread(target=_sweeper, daemon=True).start()


# ---------------------------------------------------------------- the gatekeeper
def _is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


def _same_origin(request: Request) -> bool:
    """Browsers send Origin on cross-site POSTs. A request from another site is refused."""
    origin = request.headers.get("origin")
    if not origin:
        site = request.headers.get("sec-fetch-site")
        return site in (None, "same-origin", "none")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    return urlsplit(origin).netloc.lower() == host.lower()


def _finish(resp: Response, request: Request) -> Response:
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    if hosted() and _is_https(request):
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/") or request.url.path in ("/", "/login"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.middleware("http")
async def gatekeeper(request: Request, call_next):
    _start_sweeper()
    path = request.url.path
    ip = sec.client_ip(request.client.host if request.client else None, request.headers.get("x-forwarded-for"))
    request.state.ip = ip

    def deny(status: int, msg: str, headers: dict | None = None) -> Response:
        if path.startswith("/api/") or request.method != "GET":
            return _finish(JSONResponse({"detail": msg}, status_code=status, headers=headers), request)
        return _finish(Response(msg, status_code=status, headers=headers, media_type="text/plain"), request)

    if path == "/healthz":
        return _finish(await call_next(request), request)

    # 1. IP allowlist (optional)
    if not sec.ip_allowed(ip):
        audit("blocked_ip", ip=ip, path=path)
        return deny(403, "Fixo is not available from this network.")

    # 2. HTTPS only when hosted
    if hosted() and not _is_https(request) and os.environ.get("FIXO_ALLOW_HTTP") != "1":
        if request.method == "GET":
            return _finish(RedirectResponse(str(request.url.replace(scheme="https")), status_code=308), request)
        return deny(400, "Fixo only accepts secure (https) connections.")

    # 3. Local mode: only answer requests addressed to this computer (stops DNS-rebinding tricks)
    if not hosted():
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            return deny(403, "Without FIXO_PASSWORD, Fixo only runs on this computer (open http://127.0.0.1).")

    # 4. Cross-site request protection for anything that changes state
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if not _same_origin(request):
            audit("blocked_cross_site", ip=ip, path=path)
            return deny(403, "Request from another site refused.")
        if path.startswith("/api/") and request.headers.get("x-fixo-request") != "1":
            return deny(403, "Request refused (missing Fixo header).")

    # 5. Sign-in
    if hosted():
        session = SESSIONS.get(request.cookies.get(COOKIE))
        if session is None and path not in PUBLIC_PATHS:
            if path.startswith("/api/") or request.method != "GET":
                return deny(401, "Your sign-in has expired. Reload the page and sign in again.")
            return _finish(RedirectResponse("/login", status_code=303), request)
        request.state.session = session
    else:
        request.state.session = LOCAL_SESSION

    return _finish(await call_next(request), request)


# ---------------------------------------------------------------- sign in / out
@app.get("/login")
def login_page(failed: str = "", locked: str = ""):
    msg = ""
    if locked.isdigit():
        msg = f'<p class="err">Too many wrong passwords. Try again in about {min(int(locked), 60)} minutes.</p>'
    elif failed:
        msg = '<p class="err">That password is not right (and a name is required).</p>'
    html = (STATIC / "login.html").read_text(encoding="utf-8").replace("{{MESSAGE}}", msg)
    return Response(html, media_type="text/html")


@app.post("/login")
async def login(request: Request, password: str = Form(""), name: str = Form("")):
    if not hosted():
        return RedirectResponse("/", status_code=303)
    ip = request.state.ip
    if sec.LOGIN_FAILS.blocked(ip) or sec.LOGIN_FAILS_GLOBAL.blocked("all"):
        wait = max(sec.LOGIN_FAILS.retry_after(ip), 60)
        audit("login_locked", ip=ip)
        return RedirectResponse(f"/login?locked={wait // 60 + 1}", status_code=303)
    name = " ".join(name.split())[:60]
    if not name or not sec.check_password(password[:200], os.environ["FIXO_PASSWORD"]):
        sec.LOGIN_FAILS.hit(ip)
        sec.LOGIN_FAILS_GLOBAL.hit("all")
        audit("login_failed", ip=ip, name=name)
        time.sleep(1)  # slows guessing further
        return RedirectResponse("/login?failed=1", status_code=303)
    sec.LOGIN_FAILS.reset(ip)
    token = SESSIONS.create(name, ip)
    audit("login", ip=ip, name=name)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=_is_https(request),
                    max_age=sec.SESSION_TTL_SECONDS, path="/")
    return resp


@app.post("/api/logout")
def logout(request: Request):
    s = request.state.session
    with LOCK:
        for jid, job in list(JOBS.items()):
            if job["owner"] == s["sid"]:
                _close_job(job)
                del JOBS[jid]
    SESSIONS.end(request.cookies.get(COOKIE))
    audit("logout", ip=request.state.ip, name=s["name"], sid=s["sid"])
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE, path="/")
    return resp


@app.get("/healthz")
def healthz():
    return {"ok": True}


class PlanStatus(BaseModel):
    status: str  # "todo" | "done" | "skipped"


class Decision(BaseModel):
    decision: str  # "yes" | "no" | "undo"
    confirm: bool = False  # required for changes the risk scanner flagged


# ---------------------------------------------------------------- jobs
def _who(request: Request) -> dict:
    s = request.state.session
    return {"user": s["name"], "sid": s["sid"], "ip": request.state.ip}


def _close_job(job: dict) -> None:
    """Forget the login and delete the temporary copy of the site."""
    remote = job.pop("remote", None)
    if remote:
        remote.close()
    tmp = job.get("tmp")
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)


def _purge_expired() -> None:
    now = time.time()
    with LOCK:
        for jid, job in list(JOBS.items()):
            if now - job["created"] > JOB_TTL_SECONDS:
                _close_job(job)
                del JOBS[jid]
                audit("job_expired", job=jid)


def _job(job_id: str, request: Request) -> dict:
    job = JOBS.get(job_id)
    # Each job belongs to the person who started it; others get the same answer as "no such job".
    if not job or job["owner"] != request.state.session["sid"]:
        raise HTTPException(404, "This session has ended. Start a new audit.")
    return job


PUBLIC_FIELDS = ("id", "status", "project", "logs", "proposals", "notes", "summary", "error", "pulled",
                 "dry_run", "host_key", "history", "stack", "scope", "actions", "warning", "source")
PROPOSAL_FIELDS = ("id", "issue_id", "title", "audit_finding", "severity", "action", "file", "explanation",
                   "kind", "diff", "status", "error", "risk", "risk_reasons")


def _public(job: dict) -> dict:
    out = {k: job.get(k) for k in PUBLIC_FIELDS}
    out["proposals"] = [{k: p.get(k) for k in PROPOSAL_FIELDS if k in p} for p in job["proposals"]]
    out["read_only"] = job["dry_run"] or sec.read_only_mode()
    return out


def _run_job(job: dict, pdf: bytes | None, text: str, instructions: str) -> None:
    def on_event(kind: str, data: dict) -> None:
        with LOCK:
            if kind in ("proposal", "action"):
                pass  # the agents append to the job's own lists themselves
            elif kind == "note":
                job["notes"].append(data)
            elif kind == "tool":
                job["logs"].append(f"{data['name']}: {data['args']}")
            else:
                job["logs"].append(data["text"])
            del job["logs"][:-200]

    scope, summaries, research = job["scope"], [], ""
    code_pass = job["ws"] is not None and any(s != "offpage" for s in scope)
    try:
        # 1. Research: may use the web, never sees the code.
        if any(s != "technical" for s in scope):
            planner = ResearchAgent(on_event, scope=scope, website=job["website"], facts=job["facts"], web=job["web"])
            planner.actions = job["actions"]
            try:
                summaries.append(planner.run(pdf, text, instructions))
            except Exception as e:
                if not code_pass:
                    raise
                # The code fixes are still worth having, but say plainly that this part is missing.
                with LOCK:
                    job["warning"] = ("The content, authority and local research stopped early "
                                      f"({type(e).__name__}: {str(e)[:200]}). The plan may be incomplete.")
                audit("research_error", job=job["id"], error=type(e).__name__)
            research = planner.findings()
        # 2. Code: sees the files, has no web access.
        if code_pass:
            agent = FixoAgent(job["ws"], on_event, site_domains=job["domains"], scope=scope, facts=job["facts"],
                              research=research, stack=job["stack"])
            # the agent's own lists are the job's lists, so its duplicate checks see everything
            agent.proposals, agent.actions = job["proposals"], job["actions"]
            summaries.insert(0, agent.run(pdf, text, instructions))
        with LOCK:
            job["summary"] = "\n\n".join(s for s in summaries if s)
            job["status"] = "ready"
        audit("job_ready", job=job["id"], proposals=len(job["proposals"]), notes=len(job["notes"]),
              actions=len(job["actions"]))
    except Exception as e:  # surface any failure to the UI instead of dying silently
        with LOCK:
            job["error"] = f"{type(e).__name__}: {str(e)[:300]}"
            job["status"] = "error"
        audit("job_error", job=job["id"], error=type(e).__name__)


def _open_site(source, protocol, host, port, user, password, private_key, remote_root, project, host_key, code_zip):
    """Returns (workspace_or_None, remote_or_None, tmpdir_or_None, pulled_info)."""
    if source == "url":
        return None, None, None, None  # plan only: there is no code to change
    if source == "zip":
        tmp = Path(tempfile.mkdtemp(prefix="fixo-"))
        (tmp / "site").mkdir()
        try:
            pulled = unpack(code_zip, tmp / "site")
            return Workspace(tmp / "site"), None, tmp, pulled
        except RemoteError as e:
            shutil.rmtree(tmp, ignore_errors=True)
            raise HTTPException(400, str(e))
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
    if source == "folder":
        if os.environ.get("FIXO_ALLOW_LOCAL") != "1" or hosted():
            raise HTTPException(400, "Local folders are turned off on this server. Connect to the site's server instead.")
        project = project.strip() or os.environ.get("FIXO_PROJECT", "")
        if not project:
            raise HTTPException(400, "Enter the folder that holds the website's code.")
        try:
            return Workspace(project), None, None, None
        except WorkspaceError as e:
            raise HTTPException(400, str(e))
    tmp = Path(tempfile.mkdtemp(prefix="fixo-"))  # private (0700) folder: site/ copy and backups/
    (tmp / "site").mkdir()
    remote = None
    try:
        port_n = int(port or 0)
        remote = RemoteSite(protocol, host, user, password, port_n, remote_root, private_key, host_key)
        pulled = remote.pull(tmp / "site")
        return Workspace(tmp / "site"), remote, tmp, pulled
    except (RemoteError, ValueError) as e:
        if remote:
            remote.close()
        shutil.rmtree(tmp, ignore_errors=True)
        raise HTTPException(400, "Port must be a number." if isinstance(e, ValueError) else str(e))


@app.post("/api/jobs")
async def create_job(
    request: Request,
    source: str = Form("server"),
    protocol: str = Form("sftp"),
    host: str = Form(""),
    port: str = Form(""),
    user: str = Form(""),
    password: str = Form(""),
    private_key: str = Form(""),
    host_key: str = Form(""),
    remote_root: str = Form("/"),
    project: str = Form(""),
    text: str = Form(""),
    instructions: str = Form(""),
    dry_run: str = Form(""),
    website: str = Form(""),
    facts: str = Form(""),
    scope: str = Form("technical"),
    web: str = Form(""),
    pdf: UploadFile | None = File(None),
    audit_files: list[UploadFile] = File([]),
    code_zip: UploadFile | None = File(None),
):
    if source not in ("server", "zip", "url", "folder"):
        raise HTTPException(400, "Choose where the website is.")
    areas = tuple(a for a in AREAS if a in {s.strip() for s in scope.split(",")})
    if not areas:
        raise HTTPException(400, "Choose at least one kind of SEO work.")
    website = website.strip()
    if website and "://" not in website:
        website = "https://" + website
    if website and (len(website) > 500 or not _WEBSITE.match(website)):
        raise HTTPException(400, "Enter the website address like https://www.example.com")
    if source == "url":
        if not website:
            raise HTTPException(400, "Enter the website address.")
        areas = tuple(a for a in areas if a != "technical")
        if not areas:
            raise HTTPException(400, "Technical fixes need the site's code. Add files from your computer or connect the hosting, "
                                     "or also choose content, authority or local SEO.")
    if source == "zip" and (code_zip is None or not code_zip.filename):
        raise HTTPException(400, "Choose the website's folder, files or ZIP from your computer.")
    if source == "zip" and (code_zip.size or 0) > MAX_ZIP_BYTES:
        raise HTTPException(400, "The ZIP is larger than 200 MB. Leave out node_modules, images and build folders.")
    _purge_expired()
    who = _who(request)
    sid = who["sid"]
    with LOCK:
        mine = sum(1 for j in JOBS.values() if j["owner"] == sid)
        if len(JOBS) >= MAX_JOBS:
            raise HTTPException(503, "Fixo is busy. Try again in a few minutes.")
        if mine >= sec.MAX_JOBS_PER_SESSION:
            raise HTTPException(429, "You already have audits open. Click New audit to close one first.")
    if sec.JOB_STARTS.blocked(sid):
        audit("rate_limited", what="job", **who)
        raise HTTPException(429, "Too many audits started in the last hour. Try again later.")
    for value, limit, label in ((text, MAX_TEXT_CHARS, "Audit text"), (instructions, 20_000, "Your note"),
                                (facts, 20_000, "Business facts"), (private_key, 20_000, "Private key"), (password, 1_000, "Password"),
                                (host, 253, "Server address"), (user, 200, "Username"),
                                (remote_root, 1_000, "Site folder"), (host_key, 200, "Fingerprint")):
        if len(value) > limit:
            raise HTTPException(400, f"{label} is too long.")
    pdf_bytes = None
    for f in ([pdf] if pdf is not None else []) + audit_files[:10]:
        if not f.filename:
            continue
        data = await f.read(MAX_PDF_BYTES + 1)
        if len(data) > MAX_PDF_BYTES:
            raise HTTPException(400, "Audit files can be up to 30 MB.")
        if data.startswith(b"%PDF"):
            if pdf_bytes:
                raise HTTPException(400, "Add one PDF at a time (other files can be CSV or text).")
            pdf_bytes = data
        elif f is not pdf and Path(f.filename).suffix.lower() in AUDIT_TEXT_EXTS and b"\0" not in data:
            text += f"\n\n--- {Path(f.filename).name[:100]} ---\n" + data.decode("utf-8-sig", errors="replace")
        else:
            raise HTTPException(400, "That file is not a PDF." if f is pdf else
                                "Audit files can be PDF, CSV or text. Export Excel sheets as CSV first.")
    if len(text) > MAX_TEXT_CHARS:
        raise HTTPException(400, "The audit text is too long. Export only the rows that matter, or split it into two audits.")
    if not (pdf_bytes or text.strip() or instructions.strip() or website or source == "zip"):
        raise HTTPException(400, "Add an audit file, paste the audit text, describe the fix in plain English, "
                                 "or enter the website address so Fixo can review it.")
    sec.JOB_STARTS.hit(sid)

    try:
        ws, remote, tmp, pulled = await run_in_threadpool(
            _open_site, source, protocol, host, port, user, password, private_key, remote_root, project, host_key,
            code_zip.file if code_zip is not None else None)
    except HTTPException as e:
        audit("connect_failed", host=host.strip(), protocol=protocol, reason=str(e.detail)[:120], **who)
        raise
    finally:
        password = private_key = ""  # noqa: F841  (drop our references to the login right away)

    if remote:
        label = f"{host.strip()}{remote.root}"
    elif source == "zip":
        label = Path(code_zip.filename.replace("\\", "/")).name[:120]
    else:
        label = str(ws.root) if ws else website
    domains = {host.strip().lower().removeprefix("ftp.").removeprefix("sftp.")} if remote else set()
    if website:
        domains.add(_WEBSITE.match(website).group(1).lower())
    stack = await run_in_threadpool(detect, ws) if ws else []
    use_web = web in ("1", "true", "on") and web_allowed()
    if source == "url" and not use_web:
        raise HTTPException(400, "Allow Fixo to check the supplied public page for a website-address-only audit.")
    job_id = secrets.token_urlsafe(16)
    is_dry = dry_run in ("1", "true", "on") or sec.read_only_mode()
    job = {"id": job_id, "owner": sid, "status": "working", "project": label,
           "ws": ws, "remote": remote, "tmp": tmp, "created": time.time(), "pulled": pulled,
           "dry_run": is_dry, "host_key": getattr(remote, "host_key", "") if remote else "",
           "domains": domains, "source": source, "website": website, "facts": facts, "scope": list(areas),
           "web": use_web, "stack": stack, "actions": [], "warning": "",
           "originals": {}, "pushed": {}, "history": [],
           "logs": [], "proposals": [], "notes": [], "summary": "", "error": ""}
    with LOCK:
        JOBS[job_id] = job
    audit("job_started", job=job_id, target=label, protocol=protocol if remote else source, scope=",".join(areas), web=use_web,
          stack=",".join(stack),
          remote_user=user[:60], dry_run=is_dry, host_key=job["host_key"],
          audit_pdf=bool(pdf_bytes), **who)
    threading.Thread(target=_run_job, args=(job, pdf_bytes, text, instructions), daemon=True).start()
    return {"id": job_id}


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str, request: Request):
    with LOCK:
        return JSONResponse(_public(_job(job_id, request)))


@app.delete("/api/jobs/{job_id}")
def finish_job(job_id: str, request: Request):
    """Forget the login and delete the temporary copy of the site."""
    with LOCK:
        job = _job(job_id, request)
        _close_job(job)
        del JOBS[job_id]
    audit("job_closed", job=job_id, **_who(request))
    return {"ok": True}


def _record(job: dict, request: Request, prop: dict, action: str, result: str, **extra) -> None:
    who = _who(request)
    entry = {"time": time.strftime("%H:%M:%S"), "user": who["user"], "fix": prop["id"],
             "file": prop["file"], "action": action, "result": result}
    job["history"].append(entry)
    audit("change", job=job["id"], fix=prop["id"], title=prop["title"], file=prop["file"],
          action=action, result=result, risk=prop.get("risk"), target=job["project"], **who, **extra)


def _backup_dir(job: dict) -> Path:
    return job["tmp"] / "backups" if job.get("tmp") else job["ws"].root / ".fixo" / "backups"


def _apply(job: dict, prop: dict, request: Request, confirmed: bool) -> None:
    ws, remote = job["ws"], job.get("remote")
    if job["dry_run"] or sec.read_only_mode():
        raise WorkspaceError("this audit is preview-only, so nothing can be changed")
    # Re-check the change right before writing, whatever happened since it was proposed.
    rel, before, after = ws.check_proposal(prop["action"], prop["file"], prop["find"], prop["replace"])
    risk = sec.scan_change(rel, before, after, job["domains"], prop.get("kind", "technical"))
    prop["risk"], prop["risk_reasons"] = risk["level"], risk["reasons"]
    if risk["level"] == "blocked":
        raise WorkspaceError("this change contains code that SEO fixes never need, so it is blocked")
    if risk["level"] == "review" and not confirmed:
        raise WorkspaceError("this change needs a closer look; open it, read the warning and confirm")
    target = ws.resolve(rel)
    local_original = target.read_bytes() if target.exists() else None
    server_original = local_original
    if remote:
        server_original = remote.remote_text(rel)
        if prop["action"] == "edit" and server_original != local_original:
            raise WorkspaceError("the file on the server changed after Fixo copied it")
        if prop["action"] == "create" and server_original is not None:
            raise WorkspaceError("a file with this name now exists on the server")
    # Backup of what was there before, kept for Undo and for download.
    job["originals"].setdefault(rel, server_original)
    prop.pop("pushed_hash", None)  # left over from an earlier Yes that was undone
    prop["backup"] = apply_proposal(ws, prop, _backup_dir(job))
    new_bytes = target.read_bytes()
    if remote:
        try:
            remote.push(rel, new_bytes)
        except Exception as e:
            undo_proposal(ws, prop)  # keep our copy in step with the server
            raise WorkspaceError(f"upload failed ({type(e).__name__})")
    prop["pushed_hash"] = sha256(new_bytes)
    prop["before_hash"] = sha256(server_original)


def _undo(job: dict, prop: dict) -> None:
    ws, remote = job["ws"], job.get("remote")
    if remote:
        current = remote.remote_text(prop["file"])
        target = ws.resolve(prop["file"])
        if sha256(current) != sha256(target.read_bytes() if target.exists() else None):
            raise WorkspaceError("the file on the server changed after Fixo's fix, so Undo would overwrite "
                                 "someone else's work. Use Download backup to restore it by hand")
    target = ws.resolve(prop["file"])
    before_undo = target.read_bytes() if target.exists() else None
    undo_proposal(ws, prop)
    if remote:
        try:
            if prop["action"] == "create":
                remote.delete(prop["file"])
            else:
                remote.push(prop["file"], target.read_bytes())
        except Exception as e:
            if before_undo is not None:
                target.write_bytes(before_undo)  # keep our copy in step with the server
            raise WorkspaceError(f"the server did not accept the change ({type(e).__name__})")


@app.post("/api/jobs/{job_id}/fixes/{fix_id}")
def decide(job_id: str, fix_id: str, body: Decision, request: Request):
    with LOCK:
        job = _job(job_id, request)
        prop = next((p for p in job["proposals"] if p["id"] == fix_id), None)
        if not prop:
            raise HTTPException(404, "Fix not found")
        d = body.decision
        if d == "no":
            if prop["status"] == "applied":
                raise HTTPException(400, "Already applied; use Undo.")
            prop["status"] = "rejected"
            _record(job, request, prop, "no", "skipped")
        elif d == "yes":
            if prop["status"] == "applied":
                return _public_prop(prop)
            try:
                _apply(job, prop, request, body.confirm)
                prop["status"] = "applied"
                prop.pop("error", None)
                _record(job, request, prop, "yes", "applied", before=prop["before_hash"], after=prop["pushed_hash"])
            except (WorkspaceError, RemoteError, UnicodeDecodeError) as e:
                prop["status"] = "failed"
                prop["error"] = f"Could not apply: {e}."
                _record(job, request, prop, "yes", "refused", reason=str(e)[:200])
        elif d == "undo":
            if prop["status"] != "applied":
                raise HTTPException(400, "Nothing to undo.")
            try:
                _undo(job, prop)
            except (WorkspaceError, RemoteError, OSError) as e:
                prop["error"] = f"Undo did not run: {e}."
                _record(job, request, prop, "undo", "refused", reason=str(e)[:200])
                return _public_prop(prop)
            prop["status"] = "pending"
            prop.pop("error", None)
            _record(job, request, prop, "undo", "restored")
        else:
            raise HTTPException(400, "decision must be yes, no or undo")
        return _public_prop(prop)


def _public_prop(prop: dict) -> dict:
    return {k: prop.get(k) for k in PROPOSAL_FIELDS if k in prop}


@app.post("/api/jobs/{job_id}/approve-all")
def approve_all(job_id: str, request: Request):
    """Approves only the low-risk pending fixes. Flagged ones always need their own Yes."""
    skipped = 0
    with LOCK:
        job = _job(job_id, request)
        for p in list(job["proposals"]):
            if p["status"] != "pending":
                continue
            if p.get("risk", "ok") != "ok":
                skipped += 1
                continue
            decide(job_id, p["id"], Decision(decision="yes"), request)
    return {"ok": True, "needs_review": skipped}


@app.post("/api/jobs/{job_id}/plan/{action_id}")
def mark_action(job_id: str, action_id: str, body: PlanStatus, request: Request):
    """Tick a plan item off. This only updates the list: Fixo never sends or publishes anything."""
    if body.status not in ("todo", "done", "skipped"):
        raise HTTPException(400, "status must be todo, done or skipped")
    with LOCK:
        job = _job(job_id, request)
        item = next((a for a in job["actions"] if a["id"] == action_id), None)
        if not item:
            raise HTTPException(404, "Action not found")
        item["status"] = body.status
        return item


AREA_TITLES = {"content": "Content and on-page", "offpage": "Authority and reputation (off-page)",
               "local": "Local and entity SEO", "technical": "Technical follow-up"}


@app.get("/api/jobs/{job_id}/plan.md")
def download_plan(job_id: str, request: Request):
    with LOCK:
        job = _job(job_id, request)
        out = [f"# SEO plan for {job['website'] or job['project']}", "", f"Created {time.strftime('%Y-%m-%d')} by Fixo. "
               "Check every fact in a draft before you publish or send it.", ""]
        for area, title in AREA_TITLES.items():
            items = [a for a in job["actions"] if a["area"] == area]
            if not items:
                continue
            out += [f"## {title}", ""]
            for a in items:
                out += [f"### {a['title']}", "", f"Priority: {a['priority']} | Status: {a['status']} | Where: {a['where']}", "", a["why"], ""]
                out += [f"{i}. {s}" for i, s in enumerate(a["steps"], 1)]
                if a["draft"]:
                    fence = "`" * max(3, max((len(m) for m in re.findall(r"`+", a["draft"])), default=0) + 1)
                    out += ["", "Draft:", "", fence + "text", a["draft"], fence]
                if a["sources"]:
                    out += ["", "Sources: " + ", ".join(a["sources"])]
                out.append("")
    audit("plan_downloaded", job=job_id, **_who(request))
    return Response("\n".join(out), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="fixo-seo-plan.md"'})


@app.get("/api/jobs/{job_id}/fixed.zip")
def download_fixed(job_id: str, request: Request):
    """For an uploaded ZIP: the files that approved fixes changed, in their original folders."""
    with LOCK:
        job = _job(job_id, request)
        applied = [p for p in job["proposals"] if p["status"] == "applied"]
        if job["source"] != "zip" or not applied:
            raise HTTPException(400, "There are no approved changes to download yet.")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for rel in dict.fromkeys(p["file"] for p in applied):
                z.writestr(rel, job["ws"].resolve(rel).read_bytes())
            z.writestr("FIXO-CHANGES.txt", "\n".join(
                ["Upload these files to the same folders on your hosting account, replacing the old ones.",
                 "For React, Next.js, Vue and similar projects: copy them into the project, then build, test and deploy.",
                 "Keep a copy of the old files (Download backup in Fixo) until you have checked the site.", ""]
                + [f"{p['file']}: {p['title']}" for p in applied]) + "\n")
    audit("fixed_downloaded", job=job_id, **_who(request))
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="fixo-fixed-files.zip"'})


@app.get("/api/jobs/{job_id}/backup.zip")
def download_backup(job_id: str, request: Request):
    """The original version of every file Fixo changed, plus a list of the changes."""
    with LOCK:
        job = _job(job_id, request)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            lines = [f"Fixo backup for {job['project']}", f"Created {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}", ""]
            for rel, data in job["originals"].items():
                if data is None:
                    lines.append(f"{rel}: did not exist before Fixo created it (delete it to restore)")
                else:
                    z.writestr(f"original/{rel}", data)
                    lines.append(f"{rel}: original saved in original/{rel}")
            lines += ["", "Change history:"] + [
                f"{h['time']} {h['user']} {h['action']} {h['fix']} {h['file']} -> {h['result']}" for h in job["history"]]
            z.writestr("CHANGES.txt", "\n".join(lines) + "\n")
    audit("backup_downloaded", job=job_id, **_who(request))
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="fixo-backup.zip"'})


@app.get("/api/config")
def config(request: Request):
    return {"allow_local": os.environ.get("FIXO_ALLOW_LOCAL") == "1" and not hosted(),
            "default_project": os.environ.get("FIXO_PROJECT", "") if not hosted() else "",
            "read_only": sec.read_only_mode(), "user": request.state.session["name"], "hosted": hosted(),
            "web_research": web_allowed(),
            # Lets the browser leave out images, dependencies and secret files before anything is uploaded.
            "upload": {"skip_dirs": sorted(SKIP_DIRS), "exts": sorted(TEXT_EXTS), "names": sorted(TEXT_NAMES),
                       "secret_names": sorted(sec.SENSITIVE_NAMES), "secret_ends": list(sec.SENSITIVE_SUFFIXES),
                       "max_file": MAX_FILE_BYTES, "max_total": MAX_TOTAL_BYTES, "max_files": MAX_FILES}}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
