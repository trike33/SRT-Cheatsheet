# synack-api.py for Claude

Script: [`../synack-api/synack-api.py`](../synack-api/synack-api.py); full
reference in [`../synack-api/README.md`](../synack-api/README.md). This page
is about **when and how Claude uses it**.

## Two different tokens - never mix them

| Need | Token | Where it lives |
|---|---|---|
| `categories`, `summary` (analytics, dup checks) | session token from `auth` | `/tmp/synacktoken` (default read path) |
| `submit`, `upload` (official API) | portal API token | `$SYNACK_API_TOKEN`, set by the user |

- Never print, copy, log or write either token into notes, reports,
  evidence or commit messages. Refer to them by path/variable only.
- Credentials for `auth` come from `~/.synack-api/credentials` /
  `$SYNACK_EMAIL` + `$SYNACK_PASSWORD` or a prompt. Claude never types the
  user's password; if login is needed and nothing is configured, ask the user
  to run it (`! ./synack-api.py auth`).
- TLS verification is off by default (LaunchPoint re-signs certificates).

## Analytics: duplicate and acceptance checks (use freely)

Read-only. Use before writing a report and when choosing what to hunt.

```bash
cd ~/SRT-CheatSheet/synack-api
./synack-api.py summary    --listing-id <slug> --hours-ago 72
./synack-api.py categories --listing-id <slug>                     # accepted (default)
./synack-api.py categories --listing-id <slug> --status rejected
./synack-api.py categories --listing-id <slug> --status in_queue
```

- `<slug>` is the target's listing id (e.g. `nbqebpxbdc`), the same as
  `listingId` in a submission.
- `401` = session expired -> ask the user to re-run `auth` (or run it if the
  Duo virtual device is enrolled and the user has okayed logins).
- Save a **redacted** copy to the engagement folder
  (`analytics_submissions_redacted.json`): strip researcher names, e-mails and
  any personal data found in titles.
- Summarise in `findings_notes.md`: ACCEPTED (n): asset + category list;
  REJECTED (n): asset + category (+ why, if known); IN QUEUE (n).
- Use it to: skip classes already accepted on the same asset, learn what this
  client rejects (e.g. cookie flags, "unverifiable credentials" on another
  bundle), and state duplicate risk in the hand-over.

## Upload / submit (only when the user explicitly asks)

Default is the GUI draft (`form-filling.md`). Use the API only on an explicit
request for that finding.

1. Build `vulnerability.json` from the report fields, starting from
   [`../synack-api/example_vulnerability.json`](../synack-api/example_vulnerability.json).
   Required: `listingId, title, description, impact, recommendedFix,
   cvssVector, exploitableLocations, validationSteps`; at least one step with
   an attachment (`{"path": "/abs/evidence.png"}`).
2. Show the user the JSON (minus nothing secret, there should be nothing).
3. `--dry-run` **still uploads attachments** (they stay unreferenced on
   Synack). Say so before running it.
4. `submit` without `--dry-run` only after the user confirms that exact
   finding in that turn. It must run from a LaunchPoint+ workspace.
5. Errors come back as `application/problem+json`; report `title`,
   `detail` and `invalidParams` to the user, fix, and ask again before
   resubmitting.

```bash
./synack-api.py submit --data vulnerability.json --dry-run
./synack-api.py upload --file /abs/evidence/F01_02.png       # reuse {id, secureHash}
```

## enroll-device / auth

User-driven. Claude explains steps but does not enroll devices or approve
Duo pushes on its own initiative. Each activation code is single-use; never
ask the user to paste it into chat if they can run the command themselves.
