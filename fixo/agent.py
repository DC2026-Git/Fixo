"""Fixo's agent loop.

Fixo reads an SEO audit (PDF, text, or a plain-English request), explores the
website's code with read-only tools, and records each fix as a *proposal*.
It never writes files itself: proposals wait for a human "Yes" in the UI.

Uses the Messages API with a manual tool loop (right for human-in-the-loop
workflows), Claude Sonnet 5.5, adaptive thinking, and server-side refusal fallbacks.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Callable

import anthropic

from .workspace import Workspace, WorkspaceError, unified_diff

MODEL = os.environ.get("FIXO_MODEL", "claude-sonnet-5-5")
EFFORT = os.environ.get("FIXO_EFFORT", "high")
MAX_TURNS = int(os.environ.get("FIXO_MAX_TURNS", "80"))

SYSTEM_PROMPT = """You are Fixo, an SEO fix agent working on a website's source code.

Your job:
1. Read the SEO audit or request you are given and identify every concrete, fixable SEO issue
   (titles, meta descriptions, canonical tags, headings, image alt text, structured data,
   Open Graph / Twitter tags, hreflang, robots.txt, sitemap.xml, internal links, broken links,
   lazy loading, render-blocking resources, viewport, lang attribute, redirects, and so on).
2. For each issue, find exactly where in the code it must be fixed. Explore with list_files,
   search_code and read_file. Prefer fixing the template, layout, component or config that
   generates the page over patching generated output (for example a shared <head> partial,
   a Next.js metadata export, a WordPress theme file, or an SEO plugin config in the repo).
3. Record each fix with propose_fix. Each proposal is shown to a human who must say "Yes"
   before anything changes, so make every proposal self-contained, minimal and correct:
   - 'find' must be copied character for character from the file you just read (read the file
     first; never guess), and must be unique in the file. Keep it short but unique.
   - 'replace' is the full replacement for that snippet, matching the file's indentation and style.
   - One logical change per proposal. If one issue needs edits in several files, make several
     proposals with the same issue_id.
   - Write real content, not placeholders: for a missing meta description or alt text, write a
     good one from the page's actual content. Respect length guidelines (titles about 50-60
     characters, meta descriptions about 140-160).
   - If propose_fix returns an error, read the file again and retry with a corrected snippet.
4. If an issue cannot be fixed in this codebase (it lives in a CMS database, hosting/CDN settings,
   off-page factors like backlinks, Google Search Console, or the page is not in this repo),
   record it with note_unfixable and say who or what should handle it.
   The code you can see is a copy of the site's files from its hosting account, so it may be
   WordPress, CodeIgniter, plain PHP, React or static HTML. Handle each accordingly:
   - WordPress: per-page titles, meta descriptions, image alt text in posts and SEO plugin
     settings (Yoast, Rank Math, All in One SEO) live in the database, not in these files.
     Fix what is in files (theme header.php / functions.php, templates, robots.txt, .htaccess,
     sitemap config) and use note_unfixable for database content, saying exactly where in the
     WordPress admin to change it (for example "Pages > Pricing > Yoast SEO > Meta description").
   - React / compiled output: if only built files are present, do not edit minified bundles;
     fix index.html or public files when possible, otherwise note_unfixable and say the change
     belongs in the source repository.
   - CodeIgniter / plain PHP: fix the view, layout or header partial that renders the tag.
5. Do not change anything unrelated to SEO, do not reformat files, and do not invent issues the
   audit does not support. If the audit is ambiguous, choose the most likely reading and say so
   in the explanation.

When every issue has a proposal or a note, reply with a short plain-English summary: how many
issues you found, how many fixes you proposed, and anything the human should know before approving."""


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


TOOLS = [
    {
        "name": "list_files",
        "description": "List files in the website's code folder (skips node_modules, .git, build output). "
                       "Use path to look inside a subfolder and pattern (a glob such as '*.html') to filter. "
                       "Use '.' and '' for everything.",
        "strict": True,
        "input_schema": _schema({
            "path": {"type": "string", "description": "Folder relative to the project root, '.' for the root."},
            "pattern": {"type": "string", "description": "Optional glob filter, '' for none."},
        }, ["path", "pattern"]),
    },
    {
        "name": "search_code",
        "description": "Search all text files for a string or regex (case-insensitive). Returns file:line: text. "
                       "Use it to find where titles, meta tags, <img> tags, headings, URLs from the audit, etc. are defined.",
        "strict": True,
        "input_schema": _schema({
            "query": {"type": "string"},
            "is_regex": {"type": "boolean"},
            "file_glob": {"type": "string", "description": "Optional glob to limit files, '' for all."},
        }, ["query", "is_regex", "file_glob"]),
    },
    {
        "name": "read_file",
        "description": "Read a file with line numbers (up to 400 lines per call). Use 1 and 0 to read from the start.",
        "strict": True,
        "input_schema": _schema({
            "path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer", "description": "0 means read up to 400 lines."},
        }, ["path", "start_line", "end_line"]),
    },
    {
        "name": "propose_fix",
        "description": "Record one proposed code change for human approval. Nothing is written until a human says Yes. "
                       "For action 'edit', 'find' must be an exact, unique snippet from the file and 'replace' its replacement. "
                       "For action 'create' (a new file such as robots.txt), leave 'find' empty and put the whole file in 'replace'.",
        "strict": True,
        "input_schema": _schema({
            "issue_id": {"type": "string", "description": "Short id for the audit issue, e.g. 'ISSUE-3' or the audit's own reference."},
            "title": {"type": "string", "description": "Short human-friendly title, e.g. 'Add meta description to /pricing'."},
            "audit_finding": {"type": "string", "description": "What the audit said, quoted or paraphrased."},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
            "action": {"type": "string", "enum": ["edit", "create"]},
            "file": {"type": "string", "description": "Path relative to the project root."},
            "find": {"type": "string"},
            "replace": {"type": "string"},
            "explanation": {"type": "string", "description": "Why this fixes the issue, in plain English, plus anything to double-check."},
        }, ["issue_id", "title", "audit_finding", "severity", "action", "file", "find", "replace", "explanation"]),
    },
    {
        "name": "note_unfixable",
        "description": "Record an audit issue that cannot be fixed in this codebase, with the reason and who should handle it.",
        "strict": True,
        "input_schema": _schema({
            "issue_id": {"type": "string"},
            "title": {"type": "string"},
            "reason": {"type": "string"},
        }, ["issue_id", "title", "reason"]),
    },
]


def build_request_content(audit_pdf: bytes | None, audit_text: str, instructions: str, file_tree: str) -> list:
    content: list = []
    if audit_pdf:
        content.append({
            "type": "document",
            "source": {"type": "base64", "media_type": "application/pdf",
                       "data": base64.standard_b64encode(audit_pdf).decode("ascii")},
            "title": "SEO audit report",
        })
    parts = []
    if audit_text.strip():
        parts.append(f"<audit_report>\n{audit_text.strip()}\n</audit_report>")
    if instructions.strip():
        parts.append(f"<request_from_human>\n{instructions.strip()}\n</request_from_human>")
    if audit_pdf and not instructions.strip():
        parts.append("The attached PDF is the SEO audit report. Fix the issues it identifies.")
    parts.append(f"<project_files>\n{file_tree}\n</project_files>")
    parts.append("Find where each SEO issue must be fixed in this codebase and propose the fixes.")
    content.append({"type": "text", "text": "\n\n".join(parts)})
    return content


class FixoAgent:
    """Runs one analysis job. `on_event(kind, data)` streams progress to the UI/store."""

    def __init__(self, workspace: Workspace, on_event: Callable[[str, dict], None],
                 client: anthropic.Anthropic | None = None):
        self.ws = workspace
        self.on_event = on_event
        self.client = client or anthropic.Anthropic()
        self.proposals: list[dict] = []
        self.notes: list[dict] = []

    # ----- tool execution -----
    def _run_tool(self, name: str, args: dict) -> tuple[str, bool]:
        try:
            if name == "list_files":
                return self.ws.list_files(args["path"], args["pattern"]), False
            if name == "search_code":
                return self.ws.search_code(args["query"], bool(args["is_regex"]), args["file_glob"]), False
            if name == "read_file":
                return self.ws.read_file(args["path"], int(args["start_line"]), int(args["end_line"])), False
            if name == "propose_fix":
                return self._propose(args), False
            if name == "note_unfixable":
                note = {"issue_id": args["issue_id"], "title": args["title"], "reason": args["reason"]}
                self.notes.append(note)
                self.on_event("note", note)
                return "Noted.", False
            return f"Unknown tool: {name}", True
        except WorkspaceError as e:
            return f"Error: {e}", True
        except (KeyError, TypeError, ValueError) as e:
            return f"Error: invalid tool input ({e})", True

    def _propose(self, a: dict) -> str:
        rel, before, after = self.ws.check_proposal(a["action"], a["file"], a["find"], a["replace"])
        if before == after:
            raise WorkspaceError("This change does nothing; 'replace' is identical to 'find'.")
        for p in self.proposals:
            if p["file"] == rel and p["find"] == a["find"] and p["action"] == a["action"]:
                raise WorkspaceError(
                    f"A proposal for this exact snippet already exists ({p['id']}). "
                    "Combine the changes into one proposal instead.")
        prop = {
            "id": f"F{len(self.proposals) + 1}",
            "issue_id": a["issue_id"], "title": a["title"], "audit_finding": a["audit_finding"],
            "severity": a["severity"], "action": a["action"], "file": rel,
            "find": a["find"], "replace": a["replace"], "explanation": a["explanation"],
            "diff": unified_diff(rel, before, after), "status": "pending",
        }
        self.proposals.append(prop)
        self.on_event("proposal", prop)
        return f"Recorded as {prop['id']}. It will be shown to the human for approval."

    # ----- main loop -----
    def run(self, audit_pdf: bytes | None, audit_text: str, instructions: str) -> str:
        tree = self.ws.list_files(".", "")
        messages: list = [{"role": "user", "content": build_request_content(audit_pdf, audit_text, instructions, tree)}]
        self.on_event("log", {"text": "Reading the audit and exploring the code..."})

        for _ in range(MAX_TURNS):
            response = self.client.beta.messages.create(
                model=MODEL,
                max_tokens=16000,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",  # if a safety classifier declines, the API retries on a recommended model
                thinking={"type": "adaptive"},
                output_config={"effort": EFFORT},
                cache_control={"type": "ephemeral"},
                system=SYSTEM_PROMPT,
                tools=TOOLS,
                messages=messages,
            )

            if response.stop_reason == "refusal":
                raise RuntimeError("The model declined this request. Try rephrasing the request or audit text.")

            for block in response.content:
                if block.type == "text" and block.text.strip() and response.stop_reason == "tool_use":
                    self.on_event("log", {"text": block.text.strip()})

            # Keep the full content (thinking + tool_use blocks) in history, unchanged.
            messages.append({"role": "assistant", "content": response.content})

            if response.stop_reason == "end_turn":
                return "\n".join(b.text for b in response.content if b.type == "text").strip()

            if response.stop_reason == "max_tokens":
                messages.append({"role": "user", "content": "You hit the output limit. Continue where you left off."})
                continue

            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                args = block.input if isinstance(block.input, dict) else json.loads(block.input)
                self.on_event("tool", {"name": block.name, "args": _short_args(block.name, args)})
                result, is_error = self._run_tool(block.name, args)
                tool_results.append({"type": "tool_result", "tool_use_id": block.id,
                                     "content": result, "is_error": is_error})
            if not tool_results:
                return "\n".join(b.text for b in response.content if b.type == "text").strip()
            messages.append({"role": "user", "content": tool_results})

        return f"Stopped after {MAX_TURNS} steps. The proposals so far are listed below."


def _short_args(name: str, args: dict) -> str:
    if name == "list_files":
        return f"{args.get('path')} {args.get('pattern') or ''}".strip()
    if name == "search_code":
        return repr(args.get("query", ""))[:80]
    if name == "read_file":
        return str(args.get("path"))
    if name in ("propose_fix", "note_unfixable"):
        return str(args.get("title", ""))[:100]
    return ""
