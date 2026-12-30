# Fixo 2.0 — local project uploads

Python 3.10+ required. No FTP or SFTP. Run on a trusted local computer, one process only.

Windows PowerShell:
```
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:FIXO_PASSWORD = 'choose-a-strong-password'
$env:GEMINI_API_KEY = 'your-new-key'
.\.venv\Scripts\python.exe -m fixo
```
Open http://127.0.0.1:8787 and enter any username and your configured password. For Linux/macOS use `python3 -m venv .venv`, `.venv/bin/pip install -r requirements.txt`, `export FIXO_PASSWORD=...`, `export GEMINI_API_KEY=...`, `.venv/bin/python -m fixo`.
Set FIXO_GEMINI_MODEL if the inherited default model is unavailable in your account.

Upload ZIP, files or folder; select HTML, PHP, JSX or TSX files; enter audit text or PDF (1 MB, 10 pages); authorize Gemini; review each diff; approve/reject/undo; download complete, modified-only, original ZIP or JSON report. Each analysis starts from original bytes and resets that page's approval. No uploaded code is executed. All other file types are preserved unchanged. UTF-8 HTML title and meta description edits are automated. PHP, JSX and TSX source files receive SEO analysis and manual editing with diff review and approval; automatic source rewrites are deliberately disabled for these formats. The model sees up to the first 15,000 characters of each selected non-HTML source file; large or shared projects may require additional manual review. The editor may normalize line endings. Always test edited PHP and React files in your own project before deployment. No framework builds, WordPress database changes, visual verification, or full-site crawling. Maximum 50 MB expanded project, 3000 files, 120 KB per HTML page, three projects per process. Projects are in memory and disappear on restart; delete projects when done. Download before refreshing. Avoid uploading secrets, dependencies and build caches. Original sample environment contained credential-like values; rotate them if real. No credentials included here. Not intended for Vercel or public multi-user deployment; no persistent storage or individual user isolation.

Tests: `python -m unittest discover -s tests -v`.
