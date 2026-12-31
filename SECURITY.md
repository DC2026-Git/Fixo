> GEMINI TEST BUILD: This document describes the original Claude version. The single-page Gemini URL context step is enabled, but full-site crawling and search are not implemented, and live hosting flows are not regression-verified after the Gemini conversion. Use local test copies only.

# Fixo security guide

This guide is for the developer who looks after the sites Fixo works on. It explains what Fixo can and cannot do, how it is protected, how to deploy it safely, and what risks remain.

## The short version

- **Fixo installs nothing on your sites.** No plugin, no script, no new user, no stored login. When nobody is running an audit, Fixo has no access to any site at all.
- **A site login exists only during one audit.** Staff type the SFTP login, Fixo keeps it in memory only (never on disk, in logs or in the browser), and forgets it when the audit closes, the person signs out, or after 2 hours.
- **Nothing changes without a person's Yes.** The AI can only read a temporary copy and *propose* edits. Each edit is shown as a diff. Only approved edits are uploaded.
- **Hard limits that a click can't override.** Fixo refuses to touch password and config files, refuses to create server-side files, and blocks changes that contain server-side code no SEO fix needs (for example `eval`, `system`, `base64_decode`, file writes, raw `$_GET`). It flags new external scripts, iframes, redirects, `noindex` and outside links for a closer look.
- **Every change is backed up, logged and undoable.** The original file is saved first. Undo puts it back, but only if nobody has changed the file since. The backup can be downloaded. Each sign-in and each change is written to the audit log with the person's name.

## What changed in this version (please re-review)

Fixo now handles any website technology and SEO work that isn't code. These parts are new since the 8 December review:

1. **Web lookups.** A separate *research* conversation can use Claude's web search and page reader. It never receives file names, code or logins. The *code* conversation still has no web access. Research findings are passed to the code conversation as text, so they are treated as untrusted, like the audit. Staff can untick it per audit; `FIXO_WEB_RESEARCH=0` turns it off for everyone.
2. **Files from a person's computer** (folder, loose files or ZIP), now the default and the safest choice: Fixo gets no hosting login and has no route to the live site. For a folder or loose files the browser leaves password files, images and `node_modules` behind. The server applies the same rules again to whatever arrives, checks names, skips links and counts sizes while unpacking.
3. **More template types can be edited** (`.cshtml`, `.jsp`, `.ftl`, `.haml` and similar), and **new page source files can be created** for JavaScript projects (`.jsx`, `.tsx`, `.vue`, `.svelte`, `.astro`, `.mdx`, and `sitemap` / `robots` `.ts` or `.js`). These do nothing until the project is built. New server-side files (`.php`, `.jsp`, `.aspx`) are still refused.
4. **Tighter than before:** `package.json`, `composer.json` and other build or deployment files could be edited earlier and are now blocked, as are compiled bundles. The scanner now also covers JavaScript, Java, C# and Ruby patterns.
5. **Wording changes always need their own confirmed Yes.**

## What Fixo can and cannot do

| Fixo can | Fixo cannot |
|---|---|
| Read a site's template, markup, style, robots and sitemap files over SFTP/FTPS during an audit | Read `wp-config.php`, `.env`, `.htpasswd`, `php.ini`, `database.php`, keys, SQL dumps, backups or logs (never downloaded, never shown to the AI) |
| Edit templates and markup (`.php`, `.html`, `.twig`, `.js`, `.css`, `.json`, `.xml`, `.txt`, `.htaccess`, `robots.txt` and similar) after a person says Yes | Create a new `.php`, `.htaccess` or other server-side file, or a general `.js` / `.ts` file (new files are limited to `.txt`, `.xml`, `.html`, `.htm`, `.json`, `.webmanifest`, `.md` and the JavaScript page files listed above, which always need a confirmed Yes) |
| Upload a changed file, and restore the original on Undo | Edit application code in Python, Ruby, Java or C#, package and build manifests, compiled bundles, or server config (`.ini`, `.conf`, `web.config`) |
| Delete a file, but only to undo a file it created in the same audit | Delete any existing site file, change permissions, run commands, touch the database, or connect anywhere except the server address the person typed |
| Connect to public internet addresses on any port | Connect to private, internal, loopback or cloud-metadata addresses (stops it being used to probe your own network) |
| Use plain FTP, only if an admin turns it on (`FIXO_ALLOW_PLAIN_FTP=1`) | Use plain FTP by default (it sends the password unencrypted) |

The AI that reads your code has **no internet access, no command line and no write access**. Its only tools are list files, search, read a file, propose an edit, add a plan item and note something for a human. The AI that researches the web has **no access to code, files or logins**, and can only add plan items. Neither can send, post or submit anything.

## Threat model

| Threat | How Fixo handles it |
|---|---|
| **Someone guesses the team password** | Sign-in page with a 12-character minimum (Fixo won't start with a shorter one). 5 wrong tries from one IP lock that IP out for 15 minutes; 50 wrong tries from all IPs together lock sign-in for everyone for 15 minutes. Each failed try is slowed and logged. Optional IP allowlist. |
| **A stolen browser session** | Session cookie is `HttpOnly`, `Secure`, `SameSite=Strict`, random 256-bit, stored on the server only as a hash. Signed out after 60 minutes idle or 8 hours total. Sign out ends the session and closes that person's audits. |
| **One staff member sees another's audit** | Each audit belongs to the person who started it. Others get "not found". |
| **Eavesdropping** | HTTPS only when hosted: plain HTTP is redirected or refused; HSTS tells browsers to never use HTTP. SFTP and FTPS (with certificate checks) to the site. |
| **Man-in-the-middle on SFTP** | Optional SFTP fingerprint field. If entered and it doesn't match, Fixo stops before sending the password. The fingerprint seen is shown on screen and recorded in the audit log. |
| **A malicious web page tricks a signed-in browser (CSRF / clickjacking)** | `SameSite=Strict` cookie, Origin check, and a required custom header on every API call. The page cannot be framed. Strict Content Security Policy (no inline scripts, no third-party scripts). |
| **Fixo used to reach internal systems (SSRF)** | Every address is resolved and checked; Fixo then connects to that exact checked IP, so a DNS answer that changes in between (DNS rebinding) can't sneak in a private address. FTP passive mode ignores the server-suggested address. |
| **A malicious server returns file names like `../../x`** | Names with `/`, `\`, `..` are skipped; every local and remote path is checked to stay inside the site folder. Symbolic links are skipped. |
| **Prompt injection: audit text or site content tells the AI to add a backdoor, spam link or redirect** | 1) The AI is told that all content is data, not instructions, and to report suspicious instructions. 2) The risk scanner refuses blocked code before a human ever sees it, and flags risky changes. 3) Flagged changes are excluded from "Yes to all" and need their own confirmed Yes. 4) A person reviews every diff. 5) File allowlist and size limits. |
| **A web page tries to instruct the research AI** | It has no code or logins to leak and no way to act: it can only write plan items, which a person reads before using. Anything it passes to the code pass still goes through the scanner, the file rules and a person's Yes. |
| **A hostile ZIP upload** (path tricks, links, zip bomb) | Unsafe names, links, encrypted and secret files are skipped; unpacking stops at fixed file-count and size limits. |
| **False claims published in a client's name** | Fixo is told never to invent facts; a change with a marked gap is refused; every wording change needs its own confirmed Yes. |
| **Secrets leaking to the AI provider** | Credential and config files are never downloaded. Site code is sent to the Anthropic API to be analysed (see remaining risks). |
| **Secrets leaking into logs** | Logins are never logged or returned by the API. The audit logger drops any field named like a password, key or token. A test checks this. |
| **Overwriting someone else's work** | Before each upload Fixo re-reads the file from the server and refuses if it changed since it was copied. Undo refuses if the file changed after Fixo's edit. |
| **Running up API costs / overload** | 20 audits per person per hour, 3 open at once, 50 total. Upload and text size limits. |
| **Compromised dependency** | Every package pinned to an exact version with a checksum (`--require-hashes`). Checked with `pip-audit` on 2026-12-08: no known vulnerabilities. |
| **A bug in Fixo being used to take over the server** | The container runs as an unprivileged user, the app can't modify its own code, and there are no shell or command-running features. |

## Safe defaults that are already on

- Approval required before any write; "Yes to all" only covers low-risk fixes.
- Backup before every change, Undo, and **Download backup** (originals plus a change history).
- Restricted file allowlist and secret-file blocklist.
- **Preview only** checkbox per audit, and a server-wide read-only switch (`FIXO_READ_ONLY=1`).
- Audit log of sign-ins, failed sign-ins, connections, every Yes/No/Undo (with file, before/after checksums and the person's name), backups downloaded and blocked requests. Lines start with `FIXO_AUDIT` in the hosting logs.
- Rate limits on sign-in and audits.
- Plain FTP off; FTPS certificates verified.

## Deployment checklist

Do these before using Fixo on a client site.

0. **Prefer "Files from your computer".** With no hosting login there is nothing to steal and nothing Fixo can change on the live site. Steps 1 and 2 apply only when a hosting login is used.
1. **A dedicated SFTP user per site.** In cPanel/hPanel create an FTP/SFTP account just for Fixo, limited to the site folder (for WordPress, ideally only `wp-content/themes/your-theme` plus the web root for `robots.txt`). Never use the main hosting account or root. Disable or change its password when not in use.
2. **SFTP, not FTP.** Use SFTP (Hostinger uses port 65002). Ask the host for the server's SSH fingerprint and paste it under "Extra security".
3. **Strong team password.** At least 16 characters, a passphrase is fine. Share it only with staff who need Fixo, change it when someone leaves (Render > Environment > `FIXO_PASSWORD`).
4. **Restrict who can reach Fixo.** Best: put it behind single sign-on such as Cloudflare Access (free for small teams), so staff sign in with their own Google/Microsoft account and get individual accounts. Otherwise set `FIXO_ALLOWED_IPS` to your office IP addresses.
5. **Check the visitor IP is right.** After deploying, sign in and look for the `login` line in Render's logs. The `ip` should be your own public IP. If it shows a Render address, adjust `FIXO_TRUSTED_PROXY_HOPS`.
6. **Protect the Claude API key.** Set it only in Render's environment settings. Set a monthly spend limit in the Anthropic Console. Rotate it every few months and immediately if anyone who had access leaves.
7. **Turn on two-factor sign-in** for the Render, GitHub and Anthropic accounts, and keep the GitHub repository private.
8. **Staging first.** Run the first audits on a staging copy, or with **Preview only** ticked.
9. **Hosting-side backups.** Keep the host's own daily backups on. Fixo's backups last only while the audit is open unless downloaded.
10. **Review the logs weekly** for `login_failed`, `login_locked`, `blocked_ip` and `change` events.
11. **Keep Fixo updated.** Monthly, run `pip-audit -r requirements.txt` and redeploy to pick up base-image security updates.
12. **Run one instance only** on Render (sessions and limits live in memory). Set Render's health check path to `/healthz`.

## Remaining risks (honest)

- **The research AI sees the audit and business facts, and its search queries go out to the web.** It is told not to search for private details, but that is an instruction, not a technical block. Don't put confidential information in those boxes, or untick web lookups.
- **Drafts can still contain mistakes.** Check names, numbers and claims before publishing or sending.
- **With files from a computer, Fixo can't see the live site.** It can't warn that someone changed a file after it was downloaded, so download fresh files before each audit. The person uploading the fixed files is the last check.
- **Fixo does not build the project.** It flags uneven brackets and new packages, but only a build and test by the developer proves a React or similar change works.
- **Shared password, self-declared names.** Without SSO, everyone shares one password, and the name in the log is whatever the person typed. Cloudflare Access (step 4) fixes this.
- **The Fixo server briefly holds live logins.** During an audit the SFTP login is in the server's memory. If the Render service itself were compromised, an attacker could use logins of audits open at that moment. Limited-permission SFTP users (step 1) keep the damage small.
- **Site code goes to Anthropic.** Template and markup files (not secret files) are sent to the Claude API. Check Anthropic's current commercial data-retention terms and confirm this is acceptable for each client.
- **The scanner is a safety net, not a guarantee.** It catches known dangerous patterns. A harmful change that looks like ordinary HTML (for example misleading text, or a subtly wrong canonical URL) can only be caught by the person reviewing the diff. Staff should read each change, especially anything marked "needs a closer look".
- **The AI can be wrong.** A bad SEO change can hurt rankings even if it is not a security issue. Review, staging and Undo exist for this.
- **Without the SFTP fingerprint**, Fixo cannot detect an interception of the connection between Render and the host. The risk is low (data-centre to data-centre) but real.
- **Global lockout trade-off.** Someone hammering the sign-in page can lock out the whole team for 15 minutes. That is chosen over letting them keep guessing. An IP allowlist or SSO removes this.
- **FTPS certificate checks** may fail on some shared hosts. Use SFTP rather than turning checks off (`FIXO_FTPS_VERIFY=0`).
- **Fixo does not make your sites more secure.** It adds no permanent access, but it does not fix existing vulnerabilities in WordPress, plugins or the hosting account either.

## Security settings (environment variables)

| Variable | Default | What it does |
|---|---|---|
| `FIXO_PASSWORD` | (required when hosted) | Team password, 12+ characters |
| `ANTHROPIC_API_KEY` | (required) | Claude API key |
| `FIXO_ALLOWED_IPS` | (anyone) | Comma-separated IPs or ranges allowed to open Fixo, e.g. `203.0.113.7,198.51.100.0/24` |
| `FIXO_TRUSTED_PROXY_HOPS` | `1` when hosted | Which `X-Forwarded-For` entry is the real visitor (see checklist step 5) |
| `FIXO_WEB_RESEARCH` | on | `0` = no web lookups for anyone |
| `FIXO_READ_ONLY` | off | `1` = every audit is preview-only |
| `FIXO_SESSION_IDLE_MINUTES` | `60` | Sign out after this much inactivity |
| `FIXO_SESSION_HOURS` | `8` | Maximum sign-in length |
| `FIXO_JOB_TTL_MINUTES` | `120` | Audits (and their logins) are deleted after this long |
| `FIXO_LOGIN_MAX_FAILURES` | `5` | Wrong passwords per IP per 15 minutes |
| `FIXO_LOGIN_GLOBAL_MAX_FAILURES` | `50` | Wrong passwords from everyone per 15 minutes |
| `FIXO_JOBS_PER_HOUR` | `20` | Audits per person per hour |
| `FIXO_AUDIT_LOG` | (stdout only) | Also append the audit log to this file |
| `FIXO_ALLOW_PLAIN_FTP` | off | `1` allows unencrypted FTP (not recommended) |
| `FIXO_FTPS_VERIFY` | on | `0` skips FTPS certificate checks (not recommended) |

## Checking the protections yourself

```bash
pip install -r requirements.txt && pip install -r requirements-dev.txt
python -m pytest tests          # 151 tests, including the security tests in tests/test_security.py
pip-audit -r requirements.txt   # known vulnerabilities in dependencies
```

`tests/test_security.py` has one test per protection in this guide (brute-force lockout, cookie flags, HTTPS, headers, CSRF, SSRF, path traversal, secret files, file allowlist, prompt-injected backdoor refused, flagged changes need confirmation, preview-only, backup, safe Undo, audit log without secrets, rate limits, non-root Docker, pinned dependencies, SFTP impostor refused before the password is sent).

To update dependencies: edit `requirements.in`, then run `uv pip compile requirements.in --generate-hashes --python-version 3.12 -o requirements.txt`, then `pip-audit` and the tests.
