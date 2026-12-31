"""Tests run without an API key: the Claude client is replaced by a scripted fake."""
import shutil
import sys
import time
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fixo import server  # noqa: E402
from fixo.agent import FixoAgent  # noqa: E402
from fixo.workspace import Workspace, WorkspaceError, apply_proposal, undo_proposal  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "sample"


def client(**kw):
    kw.setdefault("base_url", "http://127.0.0.1")
    return TestClient(server.app, headers={"X-Fixo-Request": "1"}, **kw)


@pytest.fixture()
def site(tmp_path):
    dst = tmp_path / "site"
    shutil.copytree(SAMPLE / "site", dst)
    return dst


def tool(i, name, **inp):
    return NS(type="tool_use", id=f"t{i}", name=name, input=inp)


class FakeClient:
    """Plays back a fixed conversation: explore, propose three fixes, note one unfixable, finish."""

    def __init__(self):
        self.calls = 0
        self.beta = NS(messages=NS(create=self.create))
        self.seen = []

    def create(self, **kw):
        self.seen.append(kw)
        self.calls += 1
        script = {
            1: [tool(1, "search_code", query="<title>", is_regex=False, file_glob="")],
            2: [tool(2, "read_file", path="index.html", start_line=1, end_line=0)],
            3: [
                tool(3, "propose_fix", issue_id="1", title="Better homepage title", audit_finding="Title is Home",
                     severity="high", action="edit", file="index.html", find="<title>Home</title>",
                     replace="<title>Acme Garden Tools | Hand-Forged Spades and Shovels</title>", explanation="Descriptive title."),
                tool(4, "propose_fix", issue_id="2", title="Add meta description", audit_finding="No meta description",
                     severity="high", action="edit", file="index.html", find='  <title>Acme Garden Tools | Hand-Forged Spades and Shovels</title>',
                     replace="x", explanation="bad: snippet not in file yet"),  # must be rejected with an error
                tool(5, "propose_fix", issue_id="3", title="Add alt text", audit_finding="Missing alt",
                     severity="medium", action="edit", file="index.html", find='<img src="/img/shovel.jpg">',
                     replace='<img src="/img/shovel.jpg" alt="Hand-forged steel shovel">', explanation="Alt text."),
                tool(6, "note_unfixable", issue_id="4", title="Thin backlink profile", reason="Off-page: needs outreach."),
            ],
        }
        if self.calls in script:
            content, stop = script[self.calls], "tool_use"
        else:
            content, stop = [NS(type="text", text="Found 4 issues, proposed 2 fixes, 1 not fixable in code.")], "end_turn"
        return NS(content=content, stop_reason=stop)


def test_workspace_blocks_escape(site):
    ws = Workspace(site)
    with pytest.raises(WorkspaceError):
        ws.read_file("../../etc/passwd")
    with pytest.raises(WorkspaceError):
        ws.resolve(".git/config")


def test_find_must_be_exact_and_unique(site):
    ws = Workspace(site)
    with pytest.raises(WorkspaceError):
        ws.check_proposal("edit", "index.html", "<title>Nope</title>", "x")
    with pytest.raises(WorkspaceError):
        ws.check_proposal("edit", "index.html", "<", "x")  # appears many times


def test_apply_and_undo(site, tmp_path):
    ws = Workspace(site)
    prop = {"id": "F1", "action": "edit", "file": "index.html", "find": "<title>Home</title>", "replace": "<title>New</title>"}
    prop["backup"] = apply_proposal(ws, prop, tmp_path / "bk")
    assert "<title>New</title>" in (site / "index.html").read_text()
    undo_proposal(ws, prop)
    assert "<title>Home</title>" in (site / "index.html").read_text()


def test_agent_proposes_but_never_writes(site):
    before = (site / "index.html").read_text()
    events = []
    agent = FixoAgent(Workspace(site), lambda k, d: events.append(k), client=FakeClient())
    summary = agent.run(None, "audit text", "")
    assert (site / "index.html").read_text() == before  # nothing written without a Yes
    assert [p["id"] for p in agent.proposals] == ["F1", "F2"]  # the bad snippet was refused
    assert agent.proposals[0]["status"] == "pending" and "+  <title>Acme" in agent.proposals[0]["diff"]
    assert len(agent.notes) == 1 and "Found 4" in summary


def test_web_flow_yes_applies_and_no_skips(site, monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("fixo.agent.anthropic.Anthropic", lambda: fake)
    monkeypatch.setenv("FIXO_ALLOW_LOCAL", "1")
    c = client()
    r = c.post("/api/jobs", data={"source": "folder", "project": str(site), "text": "audit"},)
    assert r.status_code == 200
    jid = r.json()["id"]
    for _ in range(50):
        j = c.get(f"/api/jobs/{jid}").json()
        if j["status"] != "working":
            break
        time.sleep(0.1)
    assert j["status"] == "ready" and len(j["proposals"]) == 2
    assert "<title>Home</title>" in (site / "index.html").read_text()  # still untouched

    assert c.post(f"/api/jobs/{jid}/fixes/F1", json={"decision": "yes"}).json()["status"] == "applied"
    assert c.post(f"/api/jobs/{jid}/fixes/F2", json={"decision": "no"}).json()["status"] == "rejected"
    html = (site / "index.html").read_text()
    assert "Hand-Forged Spades" in html and "alt=" not in html

    assert c.post(f"/api/jobs/{jid}/fixes/F1", json={"decision": "undo"}).json()["status"] == "pending"
    assert "<title>Home</title>" in (site / "index.html").read_text()


def test_validation_errors(site, monkeypatch):
    monkeypatch.setenv("FIXO_ALLOW_LOCAL", "1")
    c = client()
    base = {"source": "folder", "project": str(site)}
    assert c.post("/api/jobs", data=base).status_code == 400  # nothing to work from
    assert c.post("/api/jobs", data={"source": "folder", "project": "/no/such/dir", "text": "x"}).status_code == 400
    assert c.post("/api/jobs", data=base, files={"pdf": ("a.pdf", b"not a pdf")}).status_code == 400


def test_local_folders_off_by_default(site, monkeypatch):
    monkeypatch.delenv("FIXO_ALLOW_LOCAL", raising=False)
    r = client().post("/api/jobs", data={"source": "folder", "project": str(site), "text": "x"})
    assert r.status_code == 400 and "turned off" in r.json()["detail"]


def test_private_addresses_are_refused():
    from fixo.remote import RemoteError, check_host
    for bad in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", ""):
        with pytest.raises(RemoteError):
            check_host(bad)


def test_team_password(site, monkeypatch):
    monkeypatch.setenv("FIXO_PASSWORD", "correct horse battery")
    c = client(base_url="https://fixo.example.com")
    assert c.get("/", follow_redirects=False).headers["location"] == "/login"
    assert c.get("/api/config").status_code == 401
    r = c.post("/login", data={"name": "Asha", "password": "wrong"}, follow_redirects=False)
    assert "failed" in r.headers["location"] and "fixo_session" not in r.cookies
    r = c.post("/login", data={"name": "Asha", "password": "correct horse battery"}, follow_redirects=False)
    assert r.headers["location"] == "/" and "fixo_session" in c.cookies
    assert c.get("/").status_code == 200
    assert c.get("/api/config").json()["user"] == "Asha"


class FakeRemote:
    """In-memory stand-in for a hosting account: copies the sample site down, records uploads."""
    uploads: dict = {}
    closed = False

    def __init__(self, protocol, host, user, password="", port=0, remote_root="/", private_key="", host_key=""):
        self.root = remote_root
        self.host_key = "SHA256:fake"
        self.files = {"index.html": (SAMPLE / "site" / "index.html").read_bytes()}
        FakeRemote.uploads = {}
        FakeRemote.instance = self

    def pull(self, local_dir):
        for rel, data in self.files.items():
            (local_dir / rel).write_bytes(data)
        return {"files": len(self.files), "skipped": 0}

    def remote_text(self, rel):
        return FakeRemote.uploads.get(rel, self.files.get(rel))

    def push(self, rel, data):
        FakeRemote.uploads[rel] = data

    def delete(self, rel):
        FakeRemote.uploads.pop(rel, None)

    def close(self):
        FakeRemote.closed = True


def test_remote_flow_uploads_only_after_yes_and_forgets_login(monkeypatch):
    monkeypatch.setattr("fixo.agent.anthropic.Anthropic", lambda: FakeClient())
    monkeypatch.setattr(server, "RemoteSite", FakeRemote)
    c = client()
    r = c.post("/api/jobs", data={"protocol": "sftp", "host": "ftp.example.com", "user": "u", "password": "pw",
                                   "remote_root": "/public_html", "text": "audit"})
    assert r.status_code == 200, r.text
    jid = r.json()["id"]
    for _ in range(50):
        j = c.get(f"/api/jobs/{jid}").json()
        if j["status"] != "working":
            break
        time.sleep(0.1)
    assert j["status"] == "ready" and "pw" not in str(j)  # login never comes back from the API
    assert FakeRemote.uploads == {}  # nothing uploaded without a Yes

    assert c.post(f"/api/jobs/{jid}/fixes/F1", json={"decision": "yes"}).json()["status"] == "applied"
    assert b"Hand-Forged Spades" in FakeRemote.uploads["index.html"]

    # server-side file changes behind Fixo's back: the next fix is refused, not overwritten
    FakeRemote.instance.files["index.html"] = b"<html>someone else edited this</html>"
    FakeRemote.uploads.pop("index.html")
    assert c.post(f"/api/jobs/{jid}/fixes/F2", json={"decision": "yes"}).json()["status"] == "failed"
    assert "index.html" not in FakeRemote.uploads

    assert c.delete(f"/api/jobs/{jid}").status_code == 200
    assert FakeRemote.closed and c.get(f"/api/jobs/{jid}").status_code == 404
