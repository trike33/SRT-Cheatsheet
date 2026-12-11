# synack-api

`synack-api.py` is one CLI for two unrelated Synack APIs, each with its own
kind of token — don't mix them up:

| | `submit` / `upload` | `categories` / `summary` |
|---|---|---|
| API | [official, documented](https://docs.synack.com/platform/vulnerabilities/submit-a-vulnerability) vulnerability-submission API | internal, undocumented analytics API the researcher portal's web UI itself calls |
| Token | portal-generated API token | browser session token from a Duo login |
| Get the token | Researcher Portal -> Profile -> API -> Tokens | run [synackDUO](https://github.com/dinosn/synackDUO)'s `synconnect_cli.py`, which writes it to `/tmp/synacktoken` |
| Pass it via | `--token` or `$SYNACK_API_TOKEN` | `--token`, `--token-file`, or `$SYNACK_SESSION_TOKEN` (default: read `/tmp/synacktoken`) |

```bash
pip install requests
```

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
not the official API above, so it needs a different token: the session
access token a normal Duo login gets you, not a portal-generated API token.

Run [synackDUO](https://github.com/dinosn/synackDUO)'s `synconnect_cli.py`
first — by default it writes the token to `/tmp/synacktoken`, which is where
this reads it from unless you override it:

```bash
# token read from /tmp/synacktoken automatically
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
`synconnect_cli.py` for a fresh one.

## Commands

```
synack-api.py submit     --data FILE [--token TOKEN] [--fedramp] [--dry-run]
synack-api.py upload     --file FILE [--token TOKEN] [--fedramp]
synack-api.py categories --listing-id SLUG [--status accepted|rejected|in_queue] [--token TOKEN] [--token-file FILE]
synack-api.py summary    --listing-id SLUG [--hours-ago N] [--token TOKEN] [--token-file FILE]
```
