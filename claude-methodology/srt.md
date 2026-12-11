# srt on a Synack target

`srt` is this repo's Go CLI ([`../gotools/`](../gotools/), every flag in
[`../gotools/docs/commands.md`](../gotools/docs/commands.md)). This page is
how Claude uses it **inside a Synack engagement**: scope-gated, slow, saved.

## Which binary

- `/usr/local/bin/srt` can lag behind the repo (it lacked `validate`,
  `paramdiscover`, `results` on 2026-12-11). Prefer the repo build:
  `~/SRT-CheatSheet/gotools/srt` (`cd gotools && make build` to refresh).
- `srt version` in the notes when results matter.
- If a command is "unknown", rebuild; do not fall back to a different tool
  silently.

## Always: scope file first

Synack gives a list of assets (`scope_real`). Convert it once per target:

```bash
python3 ~/SRT-CheatSheet/claude-methodology/scope2burp.py scope_real > scope.json
srt burpscope -l scope.json -color never     # read it back; compare with scope_real
srt burphosts -l scope.json > scope_hosts.txt
```

- Every web command that accepts `-scope` gets `-scope scope.json`
  (`fuzz` drops out-of-scope candidates before sending).
- Hosts from passive recon (`subdomains`, `gau`, CT, CSP, CNAMEs) are
  **inventory only** until the user confirms they are in scope; never feed
  them to an active command just because they resolve.
- Third-party hosts referenced by in-scope apps (APIs, SSO, CDNs) are out
  unless listed or the user authorises them in writing.

## Traffic discipline

- Global cap on every active run: `srt -rate 5 <command> ...` (raise only
  with a reason). For `fuzz` also `-rate` per host and `-maxtime`.
- `-save` (global, before the command) so results land in the engagement's
  `.srt/srt.db` and can be queried instead of re-scanned.
- Run from the engagement folder so the DB is per target.
- Long runs: background them, write a `.pid` and `.done` marker, wait for
  the completion notice; stop only the process you started, by PID.
- Never run `portscan`/protocol clients against Synack web targets unless the
  target is a host engagement and the IPs are in scope.

## Typical uses

```bash
cd ~/avionnnnnn-w011

# 1. Live check + fingerprint of the in-scope hosts (passive-friendly)
srt -save -rate 5 probe -l scope_hosts.txt

# 2. Archived URLs for in-scope apex domains (third-party API: archive.org)
srt gau -d caixabankpc.com -sub -o urls_wayback.txt
srt sensitive -l urls_wayback.txt          # backups, configs, keys by extension
srt params    -l urls_wayback.txt          # group by vuln class (ssrf, redirect, idor...)

# 3. Drop soft-404s from a candidate list before reading it
srt -rate 5 validate -l candidates.txt -rejected rejected.txt -o valid.txt

# 4. Hidden parameters on one endpoint (small top-N first)
srt -rate 3 paramdiscover -l endpoints.txt -top 500

# 5. Scope-aware content discovery (slow, calibrated, time-boxed)
srt -save fuzz -scope scope.json -u https://www.example.com/FUZZ \
    -w wordlist.txt -ac -rate 5 -c 10 -maxtime 15m

# 6. Query what is already known instead of re-scanning
srt results -kind probe,url -status 200-299 -host example.com
srt results -kind url -q admin -keys
```

`robots`, `dirlist`, `snyk` and `subdomains` (passive crt.sh) are low-noise
and fine early. `subdomains -w` (active DNS brute force) only on apex
domains the target lists with a wildcard.

## Before an active run, write down

In `findings_notes.md`: command, scope file, rate, expected request count,
start time. After: request count, hits, what was ruled out. If a run was
started by mistake, stop it by PID and record how many requests went out.

## What srt does not replace

- Manual verification: every srt hit is a lead until reproduced with curl
  and captured (`evidence.md`).
- Bundle mining, source diffing and OOB testing are done with ad-hoc
  scripts in the scratchpad; keep them out of the repo unless the user wants
  them turned into an `srt` command.
