"""Any technology, any way in (login, ZIP, web address), and the SEO work that is not code."""
import io
import json
import time
import zipfile
from types import SimpleNamespace as NS

import pytest

from fixo import research, server
from fixo.agent import SYSTEM_PROMPT, TOOLS, FixoAgent
from fixo.research import ResearchAgent
from fixo.security import scan_change, write_refusal
from fixo.stacks import detect
from fixo.workspace import Workspace, WorkspaceError, apply_proposal, undo_proposal
from test_fixo import client, tool

NEXT_LAYOUT = """export const metadata = { title: 'Home' };

export default function RootLayout({ children }) {
  return (<html lang="en"><body>{children}</body></html>);
}
"""
NEXT_SITE = {"package.json": '{"dependencies": {"next": "16", "react": "19"}}', "app/layout.jsx": NEXT_LAYOUT,
             "app/page.jsx": 'export default function Page() {\n  return <img src="/spade.jpg" />;\n}\n'}


def write(root, files):
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return Workspace(root)


def fix(file, find, replace, action="edit", kind="technical", title="A fix"):
    return ("propose_fix", dict(kind=kind, issue_id="1", title=title, audit_finding="x", severity="high", action=action,
                                file=file, find=find, replace=replace, explanation="x"))


def act(type="brand_mentions", title="Ask example.org for a link", draft="Hello", sources=("https://example.org/a",)):
    return ("add_action", dict(type=type, title=title, why="It names the brand.", where="example.org", steps=["Send it"],
                               draft=draft, priority="high", sources=list(sources)))


class TwoPassClient:
    """Fake Claude: one script for the research pass, one for the code pass."""

    def __init__(self, plan=(), code=(), research_error=None):
        self.scripts = {"plan": list(plan), "code": list(code)}
        self.done, self.requests, self.error = set(), [], research_error
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kw):
        which = "code" if kw["system"] == SYSTEM_PROMPT else "plan"
        self.requests.append((which, kw))
        if which == "plan" and self.error:
            raise self.error
        if which not in self.done and self.scripts[which]:
            self.done.add(which)
            return NS(content=[tool(f"{which}{i}", n, **a) for i, (n, a) in enumerate(self.scripts[which])], stop_reason="tool_use")
        return NS(content=[NS(type="text", text=f"{which} done")], stop_reason="end_turn")


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return buf.getvalue()


def start(c, monkeypatch, fake, data, files=None):
    monkeypatch.setattr("fixo.agent.anthropic.Anthropic", lambda: fake)
    r = c.post("/api/jobs", data=data, files=files)
    assert r.status_code == 200, r.text
    for _ in range(100):
        j = c.get(f"/api/jobs/{r.json()['id']}").json()
        if j["status"] != "working":
            return r.json()["id"], j
        time.sleep(0.03)
    raise AssertionError("job did not finish")


# ---------------------------------------------------------------- recognising the technology
@pytest.mark.parametrize("files,expected", [
    ({"index.html": "<h1>x</h1>"}, "HTML"),
    ({"index.php": "<?php include 'header.php';", "header.php": "<title>x</title>"}, "PHP"),
    ({"wp-content/themes/a/header.php": "x", "wp-login.php": "x"}, "WordPress"),
    ({"functions.php": "x", "style.css": "x", "header.php": "x"}, "WordPress"),
    ({"resources/views/home.blade.php": "x", "composer.json": '{"require": {"laravel/framework": "^12"}}'}, "Laravel"),
    ({"application/views/header.php": "x"}, "CodeIgniter"),
    (NEXT_SITE, "Next.js"),
    ({"package.json": '{"dependencies": {"react": "19"}}', "src/App.jsx": "x"}, "React"),
    ({"package.json": '{"dependencies": {"vue": "3"}}', "src/App.vue": "x"}, "Vue"),
    ({"package.json": '{"dependencies": {"@angular/core": "21"}}'}, "Angular"),
    ({"package.json": '{"devDependencies": {"astro": "6"}}'}, "Astro"),
    ({"layout/theme.liquid": "x"}, "Shopify"),
    ({"manage.py": "x", "shop/templates/base.html": "x"}, "Django / Flask"),
    ({"app/views/layouts/application.html.erb": "x"}, "Ruby on Rails"),
    ({"Views/Shared/_Layout.cshtml": "x"}, "ASP.NET"),
    ({"src/main/webapp/index.jsp": "x"}, "Java (JSP / templates)"),
    ({"index.html": '<div id="root"></div><script src="/a.js"></script>', "a.js": "x"}, "Compiled JavaScript app"),
    ({"package.json": "{broken", "notes.xyz": "x"}, "Unrecognised"),
])
def test_stack_detection(tmp_path, files, expected):
    assert expected in detect(write(tmp_path, files))


def test_advice_for_the_stack_reaches_the_code_agent(tmp_path):
    fake = TwoPassClient()
    FixoAgent(write(tmp_path, NEXT_SITE), lambda k, d: None, client=fake).run(None, "audit", "")
    sent = fake.requests[0][1]["messages"][0]["content"][-1]["text"]
    assert "Detected: Next.js" in sent and "generateMetadata" in sent


# ---------------------------------------------------------------- editing any kind of file safely
@pytest.mark.parametrize("name", ["a.php", "a.blade.php", "a.phtml", "a.jsx", "a.tsx", "a.vue", "a.svelte", "a.astro", "a.liquid",
                                  "a.twig", "a.erb", "a.cshtml", "a.jsp", "a.component.html", "a.mdx", "a.haml", "a.ftl"])
def test_templates_of_every_stack_are_editable(tmp_path, name):
    ws = write(tmp_path, {name: "<h1>Old</h1>\n"})
    assert ws.check_proposal("edit", name, "Old", "New")[2] == "<h1>New</h1>\n"


def test_windows_line_endings_and_old_encodings_survive(tmp_path):
    original = "<title>Caf\xe9</title>\r\n<p>one</p>\r\n<p>two</p>\r\n".encode("latin-1")
    ws = write(tmp_path / "site", {"menu.php": original})
    prop = {"id": "F1", "action": "edit", "file": "menu.php", "find": "<p>one</p>\n<p>two</p>", "replace": "<h2>One</h2>\n<p>two</p>"}
    prop["backup"] = apply_proposal(ws, prop, tmp_path / "bk")
    assert (tmp_path / "site/menu.php").read_bytes() == original.replace(b"<p>one</p>", b"<h2>One</h2>")
    undo_proposal(ws, prop)
    assert (tmp_path / "site/menu.php").read_bytes() == original
    with pytest.raises(WorkspaceError, match="HTML entity"):
        ws.check_proposal("edit", "menu.php", "one", "\u20b9500")


def test_compiled_bundles_are_refused(tmp_path):
    ws = write(tmp_path, {"assets/index-a1b2.js": "x=1;" * 3000, "js/site.min.js": "a", "js/site.js": "let a = 1;\n"})
    for f, find in (("assets/index-a1b2.js", "x=1;x"), ("js/site.min.js", "a")):
        with pytest.raises(WorkspaceError, match="compiled"):
            ws.check_proposal("edit", f, find, "b")
    ws.check_proposal("edit", "js/site.js", "a = 1", "a = 2")


def test_broken_json_is_refused(tmp_path):
    ws = write(tmp_path, {"locales/en.json": '{"title": "Home"}'})
    with pytest.raises(WorkspaceError, match="invalid"):
        ws.check_proposal("edit", "locales/en.json", '"Home"', '"Home",')


def test_package_and_build_files_are_off_limits():
    for f in ("package.json", "composer.json", "web/package.json", "vercel.json", ".github/workflows/x.json"):
        assert write_refusal(f, "edit", "x"), f
    assert write_refusal("app/guide/page.tsx", "create", "x") is None
    assert write_refusal("app/sitemap.ts", "create", "x") is None
    for f in ("lib/evil.ts", "server.js", "new.php", "x.jsp", "x.aspx", "x.cshtml"):
        assert write_refusal(f, "create", "x"), f


@pytest.mark.parametrize("rel,added", [
    ("app/page.tsx", "{process.env.DB_PASSWORD}"),
    ("app/page.tsx", "import cp from 'child_process'"),
    ("app/page.tsx", "import { readFile } from 'node:fs/promises'"),
    ("a.jsp", '<% Runtime.getRuntime().exec("id"); %>'),
    ("a.aspx", '<% System.Diagnostics.Process.Start("cmd"); %>'),
    ("a.erb", "<%= File.read('/etc/passwd') %>"),
])
def test_dangerous_code_blocked_in_every_language(rel, added):
    assert scan_change(rel, "<p></p>", f"<p></p>{added}")["level"] == "blocked"


@pytest.mark.parametrize("rel,before,after,reason", [
    ("a.blade.php", "<p></p>", "<p>{!! $x !!}</p>", "without escaping"),
    ("a.tsx", "const a = 1;", "import { Helmet } from 'react-helmet-async';\nconst a = 1;", "already be installed"),
    ("a.jsx", "<p>x</p>", "<p>{x</p>", "uneven"),
    ("a.vue", "<p>x</p>", '<p v-html="x"></p>', "raw HTML"),
    ("next.config.mjs", "export default {}", "export default { trailingSlash: true }", "build settings"),
])
def test_risky_changes_in_every_language_are_flagged(rel, before, after, reason):
    r = scan_change(rel, before, after)
    assert r["level"] == "review" and any(reason in x for x in r["reasons"]), r


def test_ordinary_react_and_next_fixes_are_low_risk():
    after = NEXT_LAYOUT.replace("title: 'Home'", "title: 'Hand-forged spades | Acme', description: 'Garden spades made to last.'")
    assert scan_change("app/layout.jsx", NEXT_LAYOUT, after)["level"] == "ok"
    typed = "import type { Metadata } from 'next';\n" + after
    assert scan_change("app/layout.tsx", NEXT_LAYOUT, typed)["level"] == "ok"
    ld = '<script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />'
    assert scan_change("a.jsx", "<main></main>", f"<main>{ld}</main>")["level"] == "ok"


def test_undo_one_fix_keeps_later_fixes_in_the_same_file(monkeypatch):
    fake = TwoPassClient(code=[fix("app/layout.jsx", "'Home'", "'Acme spades'"), fix("app/layout.jsx", 'lang="en"', 'lang="en-IN"')])
    c = client()
    jid, _ = start(c, monkeypatch, fake, {"source": "zip", "text": "a"}, {"code_zip": ("s.zip", make_zip(NEXT_SITE))})
    for f in ("F1", "F2"):
        assert c.post(f"/api/jobs/{jid}/fixes/{f}", json={"decision": "yes"}).json()["status"] == "applied"
    assert c.post(f"/api/jobs/{jid}/fixes/F1", json={"decision": "undo"}).json()["status"] == "pending"
    z = zipfile.ZipFile(io.BytesIO(c.get(f"/api/jobs/{jid}/fixed.zip").content))
    assert z.read("app/layout.jsx").decode() == NEXT_LAYOUT.replace('lang="en"', 'lang="en-IN"')


# ---------------------------------------------------------------- content rules
def test_content_changes_always_need_their_own_yes(monkeypatch):
    fake = TwoPassClient(code=[fix("app/page.jsx", '"/spade.jpg" />', '"/spade.jpg" alt="Hand-forged spade" />'),
                               fix("app/layout.jsx", "'Home'", "'Spades, forged by hand'", kind="content")])
    c = client()
    jid, j = start(c, monkeypatch, fake, {"source": "zip", "text": "a", "scope": "technical,content"},
                   {"code_zip": ("s.zip", make_zip(NEXT_SITE))})
    assert [p["risk"] for p in j["proposals"]] == ["ok", "review"]
    assert c.post(f"/api/jobs/{jid}/approve-all").json()["needs_review"] == 1


def test_gaps_can_never_be_published(tmp_path):
    fake = TwoPassClient(code=[fix("app/layout.jsx", "'Home'", "'By [NEEDS: author name]'")])
    agent = FixoAgent(write(tmp_path, NEXT_SITE), lambda k, d: None, client=fake)
    agent.run(None, "a", "")
    assert agent.proposals == []


# ---------------------------------------------------------------- research pass and plan
def test_web_and_code_are_never_in_the_same_conversation(monkeypatch):
    fake = TwoPassClient(plan=[act("content_refresh", "Refresh 2019 figure", "New figure")], code=[act("eeat", "Add author bio")])
    c = client()
    data = {"source": "zip", "website": "acme.example", "scope": "technical,content,offpage,local", "web": "1", "facts": "Acme, Pune"}
    _, j = start(c, monkeypatch, fake, data, {"code_zip": ("s.zip", make_zip(NEXT_SITE))})
    plan = [kw for w, kw in fake.requests if w == "plan"]
    code = [kw for w, kw in fake.requests if w == "code"]
    names = lambda kw: {t["name"] for t in kw["tools"]}
    assert names(plan[0]) == {"web_search", "web_fetch", "add_action"}
    assert not names(code[0]) & {"web_search", "web_fetch"} and names(code[0]) == {t["name"] for t in TOOLS}
    assert "layout.jsx" not in str(plan) and "RootLayout" not in str(plan)          # no code, not even file names
    assert "Refresh 2019 figure" in code[0]["messages"][0]["content"][-1]["text"]   # findings are handed over
    assert [a["id"] for a in j["actions"]] == ["A1", "A2"] and j["stack"] == ["Next.js"]


def test_website_address_only_gives_a_plan(monkeypatch):
    fake = TwoPassClient(plan=[act(), act("local_citations", "Fix the Justdial phone number", sources=["javascript:alert(1)"])])
    c = client()
    jid, j = start(c, monkeypatch, fake, {"source": "url", "website": "https://acme.example/", "scope": "technical,offpage,local", "web": "1"})
    assert j["status"] == "ready" and j["proposals"] == [] and {w for w, _ in fake.requests} == {"plan"}
    assert [a["area"] for a in j["actions"]] == ["offpage", "local"] and j["actions"][1]["sources"] == []
    assert c.post(f"/api/jobs/{jid}/plan/A1", json={"status": "done"}).json()["status"] == "done"
    assert c.post(f"/api/jobs/{jid}/plan/A1", json={"status": "sent"}).status_code == 400
    md = c.get(f"/api/jobs/{jid}/plan.md").text
    assert "Authority and reputation" in md and "Justdial" in md and "Status: done" in md
    assert c.get(f"/api/jobs/{jid}/fixed.zip").status_code == 400


def test_admin_can_switch_web_lookups_off(monkeypatch):
    monkeypatch.setenv("FIXO_WEB_RESEARCH", "0")
    fake = TwoPassClient()
    ResearchAgent(lambda k, d: None, client=fake, website="https://acme.example").run(None, "a", "")
    assert [t["name"] for t in fake.requests[0][1]["tools"]] == ["add_action"]


def test_failed_research_does_not_lose_the_code_fixes(monkeypatch):
    fake = TwoPassClient(code=[fix("app/layout.jsx", "'Home'", "'Acme'")], research_error=RuntimeError("search is off"))
    _, j = start(client(), monkeypatch, fake, {"source": "zip", "text": "a", "scope": "technical,offpage"},
                 {"code_zip": ("s.zip", make_zip(NEXT_SITE))})
    assert j["status"] == "ready" and len(j["proposals"]) == 1 and "may be incomplete" in j["warning"]


def test_long_web_lookups_resume_and_stop_at_the_budget(monkeypatch):
    monkeypatch.setattr(research, "MAX_LOOKUPS", 2)
    search = lambda i: NS(type="server_tool_use", id=f"s{i}", name="web_search", input={"query": "acme"})
    replies = [NS(content=[search(1)], stop_reason="pause_turn", container=NS(id="box1")),
               NS(content=[search(2), tool("x", "add_action", **act()[1])], stop_reason="tool_use"),
               NS(content=[tool("y", "add_action", **act()[1])], stop_reason="max_tokens"),
               NS(content=[NS(type="text", text="ok")], stop_reason="end_turn")]
    seen = []
    fake = NS(beta=NS(messages=NS(create=lambda **kw: (seen.append(dict(kw, messages=list(kw["messages"]))), replies[len(seen) - 1])[1])))
    agent = ResearchAgent(lambda k, d: None, client=fake)
    assert agent.run(None, "a", "") == "ok" and len(agent.actions) == 1
    assert "container" not in seen[0] and seen[1]["container"] == seen[3]["container"] == "box1"
    assert seen[1]["messages"][-1]["role"] == "assistant"                       # resumed as the API asks
    assert "budget is used up" in seen[2]["messages"][-1]["content"][-1]["text"]
    assert seen[3]["messages"][-1]["content"][0]["is_error"]                    # a cut-off call is never run


# ---------------------------------------------------------------- uploads
def test_zip_skips_secrets_links_and_escapes(monkeypatch, tmp_path):
    from fixo.upload import unpack
    link = zipfile.ZipInfo("link.html")
    link.external_attr = 0o120777 << 16
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in ("site/index.html", "../evil.html", "/abs.html", "site/.env", "site/wp-config.php", "node_modules/a/i.js", "site/logo.png"):
            z.writestr(n, "x")
        z.writestr(link, "/etc/passwd")
    out = tmp_path / "out"
    out.mkdir()
    assert unpack(buf, out)["files"] == 1
    assert [p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()] == ["out/site/index.html"]


def test_zip_bomb_and_bad_zip_refused(monkeypatch):
    c = client()
    monkeypatch.setattr("fixo.upload.MAX_TOTAL_BYTES", 1000)
    data = {"source": "zip", "text": "a"}
    r = c.post("/api/jobs", data=data, files={"code_zip": ("s.zip", make_zip({f"{i}.html": "x" * 600 for i in range(3)}))})
    assert r.status_code == 400 and "too large" in r.json()["detail"]
    assert c.post("/api/jobs", data=data, files={"code_zip": ("s.zip", b"nope")}).status_code == 400
    assert c.post("/api/jobs", data=data).status_code == 400


def test_audit_accepts_csv_and_pdf_together(monkeypatch):
    fake = TwoPassClient()
    files = [("audit_files", ("audit.pdf", b"%PDF-1.4 x")), ("audit_files", ("links.csv", b"\xef\xbb\xbfsource,anchor\nspam.example,casino")),
             ("code_zip", ("s.zip", make_zip(NEXT_SITE)))]
    c = client()
    start(c, monkeypatch, fake, {"source": "zip"}, files)
    content = fake.requests[0][1]["messages"][0]["content"]
    assert content[0]["type"] == "document" and "spam.example,casino" in content[1]["text"]
    bad = [("audit_files", ("a.xlsx", b"PK\x00\x01")), ("code_zip", ("s.zip", make_zip(NEXT_SITE)))]
    assert "CSV" in c.post("/api/jobs", data={"source": "zip"}, files=bad).json()["detail"]


@pytest.mark.parametrize("data", [
    {"source": "url"}, {"source": "url", "website": "http://localhost"}, {"source": "url", "website": "file:///etc/passwd"},
    {"source": "url", "website": "https://a.example", "scope": "technical"}, {"source": "ftp"},
    {"source": "url", "website": "https://a.example", "scope": "nothing"}, {"source": "url", "website": "https://10.0.0.1/"},
])
def test_bad_requests_refused(data):
    assert client().post("/api/jobs", data=data).status_code == 400


def test_page_ids_match_the_script():
    import re
    html = (server.STATIC / "index.html").read_text()
    js = (server.STATIC / "app.js").read_text()
    assert set(re.findall(r"\$\('([a-z]+)'\)", js)) <= set(re.findall(r'id="([a-z]+)"', html))


def test_schemas_are_strict():
    for t in TOOLS:
        s = t["input_schema"]
        assert t["strict"] and set(s["required"]) == set(s["properties"]) and s["additionalProperties"] is False
    json.dumps(TOOLS)


# ---------------------------------------------------------------- files from the person's own computer
def test_local_files_need_no_login_and_come_back_fixed(monkeypatch):
    """A plain PHP site: approve one, refuse one, and get only the changed file back in its own folder."""
    files = {"shop/includes/header.php": "<title>Home</title>\r\n", "shop/index.php": "<?php include 'includes/header.php'; ?>\r\n<h1>Hi</h1>\r\n"}
    monkeypatch.setattr(server, "RemoteSite", lambda *a, **k: pytest.fail("no connection may be made"))
    fake = TwoPassClient(code=[fix("shop/includes/header.php", "Home", "Acme spades"), fix("shop/index.php", "Hi", "Hello")])
    c = client()
    jid, j = start(c, monkeypatch, fake, {"source": "zip"}, {"code_zip": ("shop.zip", make_zip(files))})
    assert j["stack"] == ["PHP"] and j["pulled"]["files"] == 2 and not j["host_key"]
    c.post(f"/api/jobs/{jid}/fixes/F1", json={"decision": "yes"})
    c.post(f"/api/jobs/{jid}/fixes/F2", json={"decision": "no"})
    z = zipfile.ZipFile(io.BytesIO(c.get(f"/api/jobs/{jid}/fixed.zip").content))
    assert sorted(z.namelist()) == ["FIXO-CHANGES.txt", "shop/includes/header.php"]
    assert z.read("shop/includes/header.php") == b"<title>Acme spades</title>\r\n"
    c.post(f"/api/jobs/{jid}/fixes/F1", json={"decision": "undo"})
    assert c.get(f"/api/jobs/{jid}/fixed.zip").status_code == 400


def test_browser_gets_the_rules_for_what_to_leave_behind():
    up = client().get("/api/config").json()["upload"]
    assert "node_modules" in up["skip_dirs"] and "wp-config.php" in up["secret_names"] and ".php" in up["exts"] and ".png" not in up["exts"]


def test_secure_option_is_first_and_preselected():
    html = (server.STATIC / "index.html").read_text()
    assert 'value="zip" checked' in html and html.index('value="zip"') < html.index('value="server"') and "Most secure" in html
