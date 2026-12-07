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

if a.host not in ("127.0.0.1", "localhost") and not os.environ.get("FIXO_PASSWORD"):
    sys.exit("Fixo can change live websites, so it will not start for a team without a password.\n"
             "Set the FIXO_PASSWORD environment variable and try again.")
if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
    print("Note: ANTHROPIC_API_KEY is not set. Fixo will fail when it first calls Claude unless you ran `ant auth login`.")

print(f"\n  Fixo is running: http://{a.host}:{a.port}\n")
uvicorn.run("fixo.server:app", host=a.host, port=a.port, log_level="warning")
