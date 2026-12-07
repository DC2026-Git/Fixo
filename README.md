# Fixo: the SEO fix agent

Give Fixo an SEO audit. It finds the code that needs fixing, shows each proposed change, and uploads only the ones a person approves with a **Yes**.

## How it works

1. **Connect to the site.** Staff enter the hosting login (SFTP, FTPS or FTP; works for Hostinger, GoDaddy, Bluehost and AWS servers) and the site's folder, for example `/public_html`. The login is used for that session only, held in memory, and never saved.
2. **Give the audit.** Upload the PDF, paste text, or describe the fix in plain English.
3. **Review.** Claude (Sonnet 5.5) works on a temporary copy of the site and lists each fix with the exact code diff, the audit finding and why it fixes it. It cannot change the live site.
4. **Say Yes.** Click **Yes** or **No** per fix (or **Yes to all pending**). Only approved changes are uploaded. If the file changed on the server since Fixo copied it, the fix is refused instead of overwriting someone's work.
5. **Undo** is available on every applied fix while the session is open. Click **New audit** to forget the login and delete the temporary copy (this also happens automatically after 2 hours).

Anything that can't be fixed in files is listed separately. For WordPress sites that includes per-page titles, meta descriptions and SEO-plugin settings, which live in the database; Fixo says where in the WordPress admin to change them. It fixes theme files, robots.txt, .htaccess and similar.

## Host it for the team

Fixo needs a small always-on server. It's packaged as a container (`Dockerfile`) and works on any container host (Render, Railway, Fly.io, Google Cloud Run, AWS App Runner). Set two secret environment variables in the host's dashboard:

| Variable | What it is |
|---|---|
| `ANTHROPIC_API_KEY` | The Claude API key (create one in the Anthropic Console). Staff never see it. |
| `FIXO_PASSWORD` | The team password staff type when they open the link. |

Fixo refuses to start for a team without `FIXO_PASSWORD`. Use the host's HTTPS link only, since logins pass through the page.

## Run it on one computer instead

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=your-key
python -m fixo --project sample/site     # a local folder (checkbox appears on the page)
# open http://127.0.0.1:8787
```

Try it with `sample/audit.txt`.

## Safety

- Connections to private network addresses are blocked, so the hosted tool can't be pointed at your internal network.
- Edits can't leave the site folder, and a fix is refused if its target snippet isn't found exactly once.
- Use SFTP when the host offers it. Plain FTP is not encrypted. Fixo does not verify SFTP server identities.
- It only edits the files the audit calls for. Keep a hosting-side backup before the first use on a live site.

## Settings (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `FIXO_MODEL` | `claude-sonnet-5-5` | Model used by the agent |
| `FIXO_EFFORT` | `high` | Thinking effort: low, medium, high, xhigh, max |
| `FIXO_MAX_TURNS` | `80` | Cap on agent steps per audit |
| `FIXO_JOB_TTL_MINUTES` | `120` | Sessions (and saved logins) expire after this long |

## Tests

`python -m pytest tests` runs without an API key or any real server, using fakes for Claude and the hosting account.
