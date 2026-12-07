# Put Fixo online with Render (about 20 minutes)

You need: a GitHub account, a Render account, a Claude API key, and a team password you choose.

## Part 1: Get the Claude API key
1. Go to https://console.anthropic.com and sign in (a separate account from claude.ai; create one if asked).
2. Add billing credit under Billing (Fixo pays per audit; a typical audit costs a small amount).
3. Open **API Keys**, click **Create Key**, name it `fixo`, and copy it. Keep it private. You only see it once.

## Part 2: Put the Fixo files on GitHub
1. Go to https://github.com/new, name the repository `fixo`, choose **Private**, and click **Create repository**.
2. On the next page click **uploading an existing file**.
3. Unzip `fixo.zip` on your computer, open the `fixo` folder, select everything inside it, and drag it all into the GitHub page. Check that the `fixo` subfolder, `Dockerfile` and `requirements.txt` show up in the list.
4. Click **Commit changes**.

## Part 3: Create the service on Render
1. Go to https://render.com, sign in, and click **New +**, then **Web Service**.
2. Choose **Build and deploy from a Git repository**, connect your GitHub account, and select the `fixo` repository.
3. Settings:
   - **Name:** `fixo-yourcompany` (this becomes part of the web address)
   - **Language:** Docker (Render picks it up from the Dockerfile)
   - **Instance Type:** Starter (about $7 a month). Do not use the Free type: it goes to sleep and loses work in progress.
4. Open **Environment Variables** and add two:
   - `ANTHROPIC_API_KEY` = the key from Part 1
   - `FIXO_PASSWORD` = the team password you choose (share it only with staff who should use Fixo)
5. Click **Create Web Service** and wait 3-5 minutes until it says **Live**.

## Part 4: Use it
1. Open the address at the top of the Render page (it ends in `.onrender.com`).
2. The browser asks for a password. Leave the username blank (or type anything) and enter the team password.
3. Try it: connect to one site, upload an audit PDF, review the fixes, and click Yes on the ones you want.

## Good to know
- Share the link and password with staff. To change the password, edit `FIXO_PASSWORD` in Render under **Environment** and it restarts.
- Sessions live in memory, so a restart or new deploy clears work in progress.
- Test first on a staging copy or a low-risk site, and keep a hosting-side backup.
