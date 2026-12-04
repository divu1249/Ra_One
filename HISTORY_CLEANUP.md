# D0: GIT HISTORY & SECRET EXPOSURE CLEANUP RUNBOOK

## Current Workspace State (Verified)
- Local `.gitignore` already ignores `.env`, `.env.*` (with `!.env.example`), `data/`, `*.wav`, and cache artifacts.
- No `.env` file is present in the local AI Studio container workspace.
- `.git` metadata is not mounted inside this container (`git status` exits `128`), so repository history cleanup **must be executed by the repository owner** on their GitHub clone (`https://github.com/divu1249/Ra_One`).

## Mandatory Owner Remediation Steps

### Step 1: Revoke & Rotate Exposed Credentials Immediately
Removing `.env` from Git history does **not** invalidate secrets already pushed to a remote repository.
1. Open the Groq Console API Keys page (`https://console.groq.com/keys`).
2. Revoke the previously committed `gsk_...` key found in the initial commit.
3. Generate a fresh `GROQ_API_KEY` and store it ONLY in your local `.env` (outside Git) or secret manager (`RA_ONE_ENV_FILE=/run/secrets/raone.env`).
4. Also rotate any other keys that ever existed in that committed `.env` (`GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `TAVILY_API_KEY`, `SUPABASE_KEY`, `RA_ONE_*` tokens/secrets).

### Step 2: Untrack `.env` & Purge From All Git History
Run from a fresh mirror or clean working clone:

```bash
# 1. Confirm current upstream HEAD
git rev-parse HEAD

# 2. Ensure .env is untracked on HEAD if still present
git rm --cached --ignore-unmatch .env
git commit -m "chore(security): ensure .env is untracked" || true

# 3. Rewrite full Git history to purge .env across all commits and branches
# Requires git-filter-repo (pip install git-filter-repo)
git filter-repo --path .env --invert-paths --force

# 4. Re-add remote (git-filter-repo removes origin for safety) and force push
git remote add origin https://github.com/divu1249/Ra_One.git
git push --force --all
git push --force --tags
```

*(Alternative if `git-filter-repo` is unavailable: use `bfg --delete-files .env` followed by `git reflog expire --expire=now --all && git gc --prune=now --aggressive`.)*

### Step 3: Verify Cleanliness on a Fresh Clone
```bash
git clone https://github.com/divu1249/Ra_One.git /tmp/raone-verify
cd /tmp/raone-verify
git log --all --full-history -- .env      # Must output nothing
git grep -E 'gsk_|AIza|tvly-|sk-' || true # Must show zero real credentials
python3 raone.py env init
python3 raone.py env check
```

### Step 4: Hardening Local Env Permissions
```bash
chmod 600 .env
# Or keep secrets outside repo completely:
export RA_ONE_ENV_FILE="$HOME/.config/raone/prod.env"
```
