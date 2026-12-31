# Fixo — Gemini test build

This experimental version uses GEMINI_API_KEY, not Anthropic credentials. It keeps the existing proposal and approval workflow. Website-address-only mode checks the single public URL entered using Gemini URL context, then prepares a plan. It does not crawl the full site, run Google Search, or check backlinks or rankings. Google must confirm URL retrieval or the job stops. Hosting login exists in the inherited code but has not been tested in this conversion; use uploaded files and a staging copy.

## Windows CMD
Extract the ZIP, open the fixo folder, type cmd in the address bar, then run:

```cmd
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
set "GEMINI_API_KEY=YOUR_NEW_GOOGLE_AI_STUDIO_KEY"
python -m fixo --project sample/site
```
Open http://127.0.0.1:8787 and upload sample/audit.txt. Stop with Ctrl+C. On later launches activate .venv and set the key again. Do not share the key. Default model: gemini-2.5-flash. If unavailable to your project, run `set "FIXO_MODEL=YOUR_AVAILABLE_MODEL"` before startup. Model access, quotas and billing depend on your Google project.

This is not a production-ready deployment. Google receives selected site code and audit content for processing. Download a backup and review every change. AI can produce incorrect changes. External API access and live hosting have not been tested. See SECURITY.md.

Tests: `python -m pip install -r requirements-dev.txt` then `python -m pytest tests`. Original Claude-specific tests remain as regression tests for the preserved legacy loop, not proof of real Gemini connectivity.

## Validation results
The five Gemini-specific simulated tests passed and local /healthz returned 200. The full inherited suite had 137 passes and 16 failures: legacy tests mock the Claude client and/or require the original Claude web research. They have not been adapted, so approval/hosting flows are not fully regression-verified in this conversion. A real Gemini request was not tested.

## Website address only
Enter a public URL, select Website address only, leave the public-page check enabled, select content, off-page or local, then run the audit. Only that URL is checked; verify recommendations yourself. An address alone does not provide source code or support automatic fixes.
