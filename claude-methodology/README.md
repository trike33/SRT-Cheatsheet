# Claude methodology for Synack Red Team work

Operating manual for Claude (Claude Code) when it works a Synack target with
this repo's tools. It covers what happens **after** a lead exists: turning it
into a report, evidence, a draft on the platform, and the tools that support
that. Hunting technique lives in the skills, not here.

| File | Use it when |
|---|---|
| [reporting.md](reporting.md) | Writing any finding: Synack form fields, client report format, title, CVSS, category, impact rules, IDOR/ACV policy |
| [evidence.md](evidence.md) | Capturing proof: raw curl captures, terminal screenshots, annotation banners, PDF renders, replay videos, redaction |
| [form-filling.md](form-filling.md) | Putting a finding into the Synack "Submit A Vulnerability" form as a **draft** through Firefox with `synack-gui` |
| [synack-api.md](synack-api.md) | `synack-api.py`: login, duplicate checks with analytics, API submission (only on explicit request) |
| [srt.md](srt.md) | Running `srt` for recon/validation on a Synack target without leaving scope or flooding it |

## Synack policy pages (local only, not in this repo)

The Synack Help Center pages **General Acceptance Policies** (uniqueness,
duplicates, additional parameters, shared code, CNAME/wildcard, XXE, URI
injection, DOM XSS, IDOR objects, SPA/REST locations) and **Vulnerability
Standards** (minimum criteria per category) are private researcher content.
They are kept on the researcher's machine in **`~/synack-helpcenter/`**
(`README.md`, and each page as the original `.pdf` plus a greppable `.txt`)
and are deliberately not committed here. Read them before choosing a
category, judging uniqueness, or writing a report. If the folder is missing,
ask the user for the pages instead of guessing the rules.

## Engagement folder layout

One folder per target (e.g. `~/avionnnnnn-w011/`). Keep it flat and predictable:

```
scope_real                 # in-scope assets, copied from the target page (source of truth)
accepted_vulns             # target's accepted list (dup check), copied from the portal
findings_notes.md          # running log: every lead, test, result, decision, with dates
attack_surface_map.md      # assets, stack, entry points, status per asset
report_<ID>_<slug>.md      # one client-format report per finding
evidence_<ID>/             # raw captures (.txt), one file per request, numbered
screenshots_raw/ screenshots/   # terminal captures / annotated versions
<ID>_*_replay.mp4|.webm    # replay video, if any
```

Scratch work (scripts, sweeps, downloaded bundles) goes in the session
scratchpad, never in the engagement folder. Anything the user will want later
is copied into the engagement folder.

## Lifecycle of a finding

1. **Scope check** the exact host + path against `scope_real` and the target's
   rules (account rules, unauthenticated-only, third-party hosts). Deny wins.
2. **Dup check** against `accepted_vulns` and `synack-api.py categories`
   (accepted / rejected / in_queue) for the same asset + category.
3. **Prove** with the smallest set of requests. Calibrate with a control
   (a request that should fail) next to every positive.
4. **Capture** raw evidence as you go (`evidence.md`), not afterwards.
5. **Log** it in `findings_notes.md`: what, where, proof, impact ceiling, open
   questions, "do not report" if it failed.
6. **Write** the report (`reporting.md`): field files first, then the client
   markdown report.
7. **Draft** on Synack (`form-filling.md`). Save Draft only.
8. **Hand over**: tell the user the draft id, what is attached, what is
   missing, and any duplicate risk. The user submits.

## Golden rules

- **Never submit.** Not via the GUI ("Review and Submit") and not via
  `synack-api.py submit`, unless the user says so for that specific finding.
  Drafts and dry runs only.
- **Ask before anything that writes to production**: registrations, OIDC
  client creation, POSTs that create records, password resets, OTP sends.
  Read the target's account rules first (e.g. "self-registration may be
  tested but the account cannot be used"; "forgot-password only on accounts
  you created").
- **Ask before widening**: internal-address probing via SSRF, ID sweeps larger
  than agreed, new hosts not in `scope_real`.
- **Small and slow by default**: a few requests, ~2 req/s for sweeps, stop the
  moment the question is answered. Stop only the processes you started.
- **Honest evidence**: every image/video says what it is (terminal capture,
  rendering, annotation). Never fake a tool screenshot.
- **No personal data out**: mask PII in evidence and form text; never paste
  tokens, cookies or the platform API token into files or images.
- **Report what failed** in the notes too, so nobody retests a dead end.
