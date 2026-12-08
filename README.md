# Fixo — Gemini / Vercel edition

Retains the Digital Catalyst SFTP audit and approval interface. This is a narrower, stateless implementation: select **one existing UTF-8 .html/.htm file (120 KB maximum)** per audit. No recursive download, background thread or in-memory job registry. Gemini recommends page titles and meta descriptions; all other changes are manual-review notes. PHP, WordPress database content, JS and repository edits are not automatically supported.

## Vercel setup

Use the existing GitHub repository and a preview branch first. Root directory is the repository root, framework FastAPI, default build/install commands. `pyproject.toml` declares the entrypoint and dependencies. Configure these server-side environment variables in Preview and Production as appropriate:

- `FIXO_PASSWORD`: strong team password, required for every request.
- `GEMINI_API_KEY`: Google AI Studio key (https://aistudio.google.com/apikey).
- `FIXO_STATE_KEY`: independent Fernet encryption key, generated locally with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Do not reuse passwords or API keys. Changing this invalidates outstanding proposals.
- `FIXO_GEMINI_MODEL`: optional, defaults to `gemini-3.1-flash-lite`. Verify availability in your AI Studio project.
- `FIXO_SFTP_PORTS`: optional comma-separated allowlist, default `22,65002`.

No Anthropic or Render credentials, database, or other paid API required. Free Gemini quotas and data policies apply. Do not send confidential content to free AI services. Never commit actual secrets.

## Usage

1. Sign in with blank username and the team password.
2. Enter SFTP host, port, restricted username/password, exact absolute website folder, and independently verified SSH SHA256 fingerprint (ask hosting provider). Enter a relative HTML path, e.g. `index.html`.
3. Paste audit text/instructions or upload a PDF (1 MB, 10 pages, text extraction only). Confirm authorization to send audit and selected page text to Gemini. No full source or credentials intentionally sent to Gemini; simple secret screening is not a guarantee.
4. Wait for the bounded single-file request. Gemini and SFTP have per-operation timeouts; total duration still depends on network and Vercel limits.
5. Review exact diff. Click Yes, download original backup, confirm and re-enter SFTP password. The server verifies the current file matches the reviewed original, then attempts a same-directory atomic SFTP POSIX rename and verifies the result. Hosts without POSIX rename support cannot use automatic application. No unsafe overwrite fallback is provided.
6. Undo from the same open review within one hour, if the current file still equals the applied version. Keep the downloaded backup for recovery beyond the session.

No credentials are stored across requests. Proposal state (before/after and connection coordinates, excluding password) is encrypted/authenticated in a short-lived token held in browser memory. Reloading or starting a new audit loses the review. Shared team authentication does not provide individual user or client isolation. SFTP directory and stale-file checks reduce but cannot eliminate races with concurrent writers. Do not use concurrently with another deployment. A request interrupted after replacement may have applied the change even if no response arrived; inspect the target and backup before retrying. The temporary remote file may be visible to the web server depending on its configuration; use staging and configure it to deny dotfiles. This is not a production security certification.

## Local testing

Python 3.12 recommended. `python -m venv venv`, activate it, then `pip install -r requirements.txt` and `pip install pytest`. Export the variables above locally (not in Git), run `python -m pytest -q`, then `python -m fixo`. Browse http://127.0.0.1:8787. Local folder mode is not available in this edition. Tests simulate SFTP and Gemini; live Vercel deployment, real hosting and AI calls must be verified on a staging site. No guaranteed completion time.
