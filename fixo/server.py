"""Fixo web app: a simple front end + JSON API.

Flow: connect to where the site's code lives (SFTP / FTPS / FTP) -> submit the audit
(PDF / pasted text / plain English) -> the agent proposes fixes -> a human clicks Yes or No
on each -> only approved fixes are uploaded, with a backup kept for Undo.

Hosted use: set FIXO_PASSWORD (team password) and ANTHROPIC_API_KEY on the server.
Local/dev use on one's own computer: set FIXO_ALLOW_LOCAL=1 to also allow a local folder.
"""
from __future__ import annotations

import base64
import os
import secrets
import shutil
import tempfile
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .agent import FixoAgent
from .remote import RemoteError, RemoteSite
from .workspace import Workspace, WorkspaceError, apply_proposal, undo_proposal

STATIC = Path(__file__).parent / "static"
MAX_PDF_BYTES = 30 * 1024 * 1024
JOB_TTL_SECONDS = int(os.environ.get("FIXO_JOB_TTL_MINUTES", "120")) * 60
MAX_JOBS = 50

app = FastAPI(title="Fixo", docs_url=None, redoc_url=None)
JOBS: dict[str, dict] = {}
LOCK = threading.RLock()


# ---------- team password (hosted use) ----------
@app.middleware("http")
async def require_password(request: Request, call_next):
    expected = os.environ.get("FIXO_PASSWORD", "")
    if expected:
        ok = False
        header = request.headers.get("authorization", "")
        if header.lower().startswith("basic "):
            try:
                supplied = base64.b64decode(header[6:]).decode("utf-8", "replace").partition(":")[2]
                ok = secrets.compare_digest(supplied.encode(), expected.encode())
            except Exception:
                ok = False
        if not ok:
            return Response("Fixo: password required", status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="Fixo"'})
    return await call_next(request)


class Decision(BaseModel):
    decision: str  # "yes" | "no" | "undo"


# ---------- jobs ----------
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


def _job(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "This session has ended. Start a new audit.")
    return job


def _public(job: dict) -> dict:
    return {k: job[k] for k in ("id", "status", "project", "logs", "proposals", "notes", "summary", "error", "pulled")}


def _run_job(job: dict, pdf: bytes | None, text: str, instructions: str) -> None:
    def on_event(kind: str, data: dict) -> None:
        with LOCK:
            if kind == "proposal":
                pass  # the agent appends to job["proposals"] itself (shared list)
            elif kind == "note":
                job["notes"].append(data)
            elif kind == "tool":
                job["logs"].append(f"{data['name']}: {data['args']}")
            else:
                job["logs"].append(data["text"])

    try:
        agent = FixoAgent(job["ws"], on_event)
        # the agent's own list is the job's list, so its duplicate checks see every proposal
        agent.proposals = job["proposals"]
        summary = agent.run(pdf, text, instructions)
        with LOCK:
            job["summary"] = summary
            job["status"] = "ready"
    except Exception as e:  # surface any failure to the UI instead of dying silently
        with LOCK:
            job["error"] = f"{type(e).__name__}: {e}"
            job["status"] = "error"


def _open_site(source, protocol, host, port, user, password, private_key, remote_root, project):
    """Returns (workspace, remote_or_None, tmpdir_or_None, pulled_info)."""
    if source == "folder":
        if os.environ.get("FIXO_ALLOW_LOCAL") != "1":
            raise HTTPException(400, "Local folders are turned off on this server. Connect to the site's server instead.")
        project = project.strip() or os.environ.get("FIXO_PROJECT", "")
        if not project:
            raise HTTPException(400, "Enter the folder that holds the website's code.")
        try:
            return Workspace(project), None, None, None
        except WorkspaceError as e:
            raise HTTPException(400, str(e))
    tmp = Path(tempfile.mkdtemp(prefix="fixo-"))  # holds site/ (copy of the code) and backups/
    (tmp / "site").mkdir()
    remote = None
    try:
        remote = RemoteSite(protocol, host, user, password, int(port or 0), remote_root, private_key)
        pulled = remote.pull(tmp / "site")
        return Workspace(tmp / "site"), remote, tmp, pulled
    except (RemoteError, ValueError) as e:
        if remote:
            remote.close()
        shutil.rmtree(tmp, ignore_errors=True)
        raise HTTPException(400, "Port must be a number." if isinstance(e, ValueError) else str(e))


@app.post("/api/jobs")
async def create_job(
    source: str = Form("server"),
    protocol: str = Form("sftp"),
    host: str = Form(""),
    port: str = Form(""),
    user: str = Form(""),
    password: str = Form(""),
    private_key: str = Form(""),
    remote_root: str = Form("/"),
    project: str = Form(""),
    text: str = Form(""),
    instructions: str = Form(""),
    pdf: UploadFile | None = File(None),
):
    _purge_expired()
    if len(JOBS) >= MAX_JOBS:
        raise HTTPException(503, "Fixo is busy. Try again in a few minutes.")
    pdf_bytes = None
    if pdf is not None and pdf.filename:
        pdf_bytes = await pdf.read()
        if not pdf_bytes.startswith(b"%PDF"):
            raise HTTPException(400, "That file is not a PDF.")
        if len(pdf_bytes) > MAX_PDF_BYTES:
            raise HTTPException(400, "PDF is larger than 30 MB.")
    if not (pdf_bytes or text.strip() or instructions.strip()):
        raise HTTPException(400, "Add a PDF, paste the audit text, or describe the fix in plain English.")

    ws, remote, tmp, pulled = await run_in_threadpool(
        _open_site, source, protocol, host, port, user, password, private_key, remote_root, project)

    label = f"{host.strip()}{remote.root}" if remote else str(ws.root)
    job = {"id": uuid.uuid4().hex[:12], "status": "working", "project": label,
           "ws": ws, "remote": remote, "tmp": tmp, "created": time.time(), "pulled": pulled,
           "logs": [], "proposals": [], "notes": [], "summary": "", "error": ""}
    with LOCK:
        JOBS[job["id"]] = job
    threading.Thread(target=_run_job, args=(job, pdf_bytes, text, instructions), daemon=True).start()
    return {"id": job["id"]}


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    with LOCK:
        return JSONResponse(_public(_job(job_id)))


@app.delete("/api/jobs/{job_id}")
def finish_job(job_id: str):
    """Forget the login and delete the temporary copy of the site."""
    with LOCK:
        job = _job(job_id)
        _close_job(job)
        del JOBS[job_id]
    return {"ok": True}


def _push(job: dict, rel: str, data: bytes | None) -> None:
    remote = job.get("remote")
    if not remote:
        return
    if data is None:
        remote.delete(rel)
    else:
        remote.push(rel, data)


def _backup_dir(job: dict) -> Path:
    return job["tmp"] / "backups" if job.get("tmp") else job["ws"].root / ".fixo" / "backups"


@app.post("/api/jobs/{job_id}/fixes/{fix_id}")
def decide(job_id: str, fix_id: str, body: Decision):
    with LOCK:
        job = _job(job_id)
        ws = job["ws"]
        prop = next((p for p in job["proposals"] if p["id"] == fix_id), None)
        if not prop:
            raise HTTPException(404, "Fix not found")
        d = body.decision
        if d == "no":
            if prop["status"] == "applied":
                raise HTTPException(400, "Already applied; use Undo.")
            prop["status"] = "rejected"
        elif d == "yes":
            if prop["status"] == "applied":
                return prop
            target = ws.resolve(prop["file"])
            original = target.read_bytes() if target.exists() else None
            try:
                remote = job.get("remote")
                if remote and prop["action"] == "edit" and remote.remote_text(prop["file"]) != original:
                    raise WorkspaceError("the file on the server changed after Fixo copied it")
                prop["backup"] = apply_proposal(ws, prop, _backup_dir(job))
                try:
                    _push(job, prop["file"], target.read_bytes())
                except Exception as e:
                    undo_proposal(ws, prop)  # keep our copy in step with the server
                    raise WorkspaceError(f"upload failed ({e})")
                prop["status"] = "applied"
                prop.pop("error", None)
            except (WorkspaceError, RemoteError, UnicodeDecodeError) as e:
                prop["status"] = "failed"
                prop["error"] = f"Could not apply: {e}."
        elif d == "undo":
            if prop["status"] != "applied":
                raise HTTPException(400, "Nothing to undo.")
            undo_proposal(ws, prop)
            try:
                target = ws.resolve(prop["file"])
                _push(job, prop["file"], target.read_bytes() if target.exists() else None)
            except Exception as e:
                prop["status"] = "failed"
                prop["error"] = f"Undo could not be uploaded ({e}). The site still has the change; restore the file manually."
                return prop
            prop["status"] = "pending"
        else:
            raise HTTPException(400, "decision must be yes, no or undo")
        return prop


@app.post("/api/jobs/{job_id}/approve-all")
def approve_all(job_id: str):
    with LOCK:
        job = _job(job_id)
        for p in list(job["proposals"]):
            if p["status"] == "pending":
                decide(job_id, p["id"], Decision(decision="yes"))
    return {"ok": True}


@app.get("/api/config")
def config():
    return {"allow_local": os.environ.get("FIXO_ALLOW_LOCAL") == "1", "default_project": os.environ.get("FIXO_PROJECT", "")}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
