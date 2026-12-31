import argparse
import os
import sys

import uvicorn

p = argparse.ArgumentParser(prog="fixo", description="Fixo: the SEO fix agent")
p.add_argument("--project", help="Folder with a website's code, for use on your own computer only")
p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
p.add_argument("--host", default="127.0.0.1", help="Use 0.0.0.0 only when hosting for a team (needs FIXO_PASSWORD)")
a = p.parse_args()

if a.project:
    os.environ["FIXO_PROJECT"] = a.project
    os.environ["FIXO_ALLOW_LOCAL"] = "1"  # you chose a local folder, so allow it

LOOPBACK = ("127.0.0.1", "localhost", "::1")
password = os.environ.get("FIXO_PASSWORD", "")
if a.host not in LOOPBACK and not password:
    sys.exit("Fixo can change live websites, so it will not start for a team without a password.\n"
             "Set the FIXO_PASSWORD environment variable and try again.")
if password and len(password) < 12:
    sys.exit("FIXO_PASSWORD is too short. Use at least 12 characters (a long passphrase is best).")
if password and os.environ.get("FIXO_ALLOW_LOCAL") == "1":
    sys.exit("Local folders (--project / FIXO_ALLOW_LOCAL) are for one computer only and can't be "
             "combined with team hosting. Remove FIXO_ALLOW_LOCAL.")
if a.host not in LOOPBACK and os.environ.get("FIXO_ALLOW_LOCAL") == "1":
    sys.exit("Local folders can only be used with --host 127.0.0.1.")
if not os.environ.get("GEMINI_API_KEY"):
    print("Note: GEMINI_API_KEY is not set. Add it before running an audit.")

print(f"\n  Fixo is running: http://{a.host}:{a.port}\n")
uvicorn.run("fixo.server:app", host=a.host, port=a.port, log_level="warning",
            server_header=False, date_header=False, access_log=False,
            proxy_headers=False,  # Fixo reads the proxy headers itself (see security.client_ip)
            limit_concurrency=100, timeout_keep_alive=10)
