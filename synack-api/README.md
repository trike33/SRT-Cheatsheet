# synack-api

`synack-api.py` is one CLI covering login and two unrelated Synack APIs,
each with its own kind of token — don't mix them up:

| | `auth` | `submit` / `upload` | `categories` / `summary` |
|---|---|---|---|
| What | logs in with a Duo push (no phone needed) and writes a session token | the official, [documented](https://docs.synack.com/platform/vulnerabilities/submit-a-vulnerability) vulnerability-submission API | internal, undocumented analytics API the researcher portal's web UI itself calls |
| Token it needs | your account email + password | a portal-generated API token | the session token `auth` produces |
| Get the token | — (produces one) | Researcher Portal -> Profile -> API -> Tokens | run `./synack-api.py auth` |
| Pass it via | `--email`/`$SYNACK_EMAIL`, `$SYNACK_PASSWORD` or a prompt | `--token` or `$SYNACK_API_TOKEN` | `--token`, `--token-file`, or `$SYNACK_SESSION_TOKEN` (default: read `/tmp/synacktoken`) |

```bash
pip install -r requirements.txt
```

## Logging in (`enroll-device`, `auth`)

Ported from [dinosn/synackDUO](https://github.com/dinosn/synackDUO)
(`main.py` + `synconnect_cli.py`), combined into one in-process flow: no
physical device needed, and no shelling out to a second script.

It works by registering a *virtual* Duo Mobile push device against your own
account — the same enrollment a real phone does — and then signing that
device's own push approvals with its saved key, instead of a human tapping
Approve.

### One-time: enroll the virtual device

You need a Duo activation code, the same one a real phone would consume
from a QR code or an enrollment link. To get one:

1. In the Synack portal, go to add/re-add a Duo Mobile device (or follow a
   Duo enrollment email) as if setting up a new phone.
2. When it shows a QR code, don't scan it with Duo Mobile. Instead, scan it
   with any plain QR reader (or open the "can't scan" text link, viewable on
   desktop) to read the raw code, shaped like `<code>-<base64 host>`.
3. **Do not press "Activate Duo Mobile" / finish the real app enrollment** —
   that would consume the code there instead. You only need the code itself.

```bash
./synack-api.py enroll-device --code "<code>-<host>"
```

This saves an RSA key and the device's registration under
`~/.synack-api/` (override with `--device-key-file`/`--device-file`, or
point the whole thing elsewhere with `$SYNACK_API_HOME`). `auth` uses it
automatically from then on. Re-running `enroll-device` overwrites it, and
needs a fresh activation code (each one is single-use).

### Logging in

```bash
export SYNACK_EMAIL=you@example.com      # or pass --email
export SYNACK_PASSWORD=...               # or get prompted (never pass it as a CLI flag)

./synack-api.py auth
# Logged in. Token written to /tmp/synacktoken.
```

This logs in, triggers a Duo push to the enrolled virtual device, approves
it itself, and writes the resulting session token to `--token-file`
(default `/tmp/synacktoken` — the same default `categories`/`summary` read
from, so the handoff is automatic).

If you'd rather push to a real device and tap Approve by hand — no virtual
device needed — pass its pkey directly:

```bash
./synack-api.py auth --primary-pkey DPxxxxxxxxxxxxxxxxxx
```

`--fallback-pkey` adds a second device (e.g. your real phone) the script
falls back to, manually approved, if the primary push isn't approved within
60 seconds. See synackDUO's README for how to find a device's pkey from
your browser's traffic to `/pre_authn/evaluation`.

## Submitting a vulnerability

Requests must originate from a LaunchPoint+ workspace — run this from inside
one.

```bash
export SYNACK_API_TOKEN=...   # Researcher Portal -> Profile -> API -> Tokens
```

Describe the vulnerability in a JSON file matching the API's `NewVulnerability`
schema — see [`example_vulnerability.json`](example_vulnerability.json). Then:

```bash
# Preview the fully-resolved payload (attachments uploaded/encoded) without submitting
./synack-api.py submit --data vulnerability.json --dry-run

# Submit it
./synack-api.py submit --data vulnerability.json
```

Add `--fedramp` to hit `platform.synack.us` instead of the commercial
`platform.synack.com` API.

### Required fields

`listingId`, `title`, `description`, `impact`, `recommendedFix`, `cvssVector`
(a full CVSS 3.0/3.1/4.0 base vector), `exploitableLocations` and
`validationSteps`. At least one validation step must carry an attachment.

### Attachments

Attachments are uploaded first and referenced second; there is no separate
"link" call. The flow is two API calls, in this order:

1. **Upload** each evidence file: `POST /v1/attachments` (multipart, up to
   300 MB) returns an `id` and `secureHash`.
2. **Submit** the vulnerability: `POST /v1/vulnerabilities` carries those
   `{id, secureHash}` pairs in `validationSteps[].attachments`. That reference
   is what ties the file to the submission, and at least one step must have one.

`submit` does both for you: every `{"path": ...}` entry is uploaded (step 1)
and swapped for its `{id, secureHash}` before the payload is validated and
posted (step 2). `--dry-run` skips step 2 but still performs the uploads, so a
dry run can leave unreferenced attachments on Synack. Accepted types: images
(.png .jpg .jpeg .tif .tiff), video (.mp4 .m4v .mov .webm .mpg .mpeg .avi),
documents (.pdf .docx .xls .xlsx .ppt), text (.txt .csv .html .htm) and
archives (.zip .tar); the extension must match the content. The script does
not pre-check type or size, the API rejects bad files.

Each item in a `validationSteps[].attachments` array can be:

- `{"path": "evidence/shot.png"}` — the script uploads the file via
  `POST /v1/attachments` first and substitutes the returned `id`/`secureHash`.
  Works for files up to 300 MB.
- `{"inlinePath": "evidence/shot.png"}` — the script base64-encodes the file
  inline instead of uploading it separately. Must be 5 MB or smaller; the
  content type is guessed from the extension unless `contentType` is given.
- an already-resolved `{"id": ..., "secureHash": ...}` or inline
  `{"name": ..., "value": ..., "contentType": ..., "contentEncoding": "base64"}`
  object, if you uploaded it yourself.

To upload one file ahead of time and reuse its reference across multiple
submissions:

```bash
./synack-api.py upload --file evidence/shot.png
# {"id": 8412773, "secureHash": "...", ...}
```

### Errors

The API returns `application/problem+json` on failure; the script surfaces
`title`, `detail` and any `invalidParams` (field name + reason) in its error
message.

## Vulnerability-submission analytics

Read a target's submission history — how many vulnerabilities you've had
accepted/rejected/queued, broken down by category, or a time-windowed
summary. This hits the same internal endpoints the researcher portal's web
UI does (`/api/listing_analytics/categories` and `/api/listing_analytics/submissions`),
not the official API above, so it needs the session token `auth` produces,
not a portal-generated API token.

```bash
# token read from /tmp/synacktoken automatically (what `auth` just wrote)
./synack-api.py categories --listing-id k3v9x2mq7d
./synack-api.py categories --listing-id k3v9x2mq7d --status rejected
./synack-api.py summary --listing-id k3v9x2mq7d --hours-ago 72

# or point at/pass the token explicitly
./synack-api.py categories --listing-id k3v9x2mq7d --token-file /tmp/synacktoken
SYNACK_SESSION_TOKEN=eyJ... ./synack-api.py categories --listing-id k3v9x2mq7d
```

`--listing-id` is the target's slug (the same value as `listingId` in the
`submit` payload). `categories --status` is one of `accepted` (default),
`rejected` or `in_queue`. A `401` means the token expired — re-run
`./synack-api.py auth` for a fresh one.

## Commands

```
synack-api.py enroll-device --code CODE [--device-key-file FILE] [--device-file FILE]
synack-api.py auth          [--email EMAIL] [--primary-pkey PKEY] [--fallback-pkey PKEY]
                             [--device-key-file FILE] [--device-file FILE] [--token-file FILE]
synack-api.py submit        --data FILE [--token TOKEN] [--fedramp] [--dry-run]
synack-api.py upload        --file FILE [--token TOKEN] [--fedramp]
synack-api.py categories    --listing-id SLUG [--status accepted|rejected|in_queue] [--token TOKEN] [--token-file FILE]
synack-api.py summary       --listing-id SLUG [--hours-ago N] [--token TOKEN] [--token-file FILE]
```
