# synack-api

A Python script for submitting vulnerabilities through the Synack Researcher
API, per [the official docs](https://docs.synack.com/platform/vulnerabilities/submit-a-vulnerability).
Requests must originate from a LaunchPoint+ workspace — run this from inside
one.

```bash
pip install requests
export SYNACK_API_TOKEN=...   # Researcher Portal -> Profile -> API -> Tokens
```

## Usage

Describe the vulnerability in a JSON file matching the API's `NewVulnerability`
schema — see [`example_vulnerability.json`](example_vulnerability.json). Then:

```bash
# Preview the fully-resolved payload (attachments uploaded/encoded) without submitting
./submit_vulnerability.py submit --data vulnerability.json --dry-run

# Submit it
./submit_vulnerability.py submit --data vulnerability.json
```

Use `--fedramp` to hit `platform.synack.us` instead of the commercial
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
./submit_vulnerability.py upload --file evidence/shot.png
# {"id": 8412773, "secureHash": "...", ...}
```

### Errors

The API returns `application/problem+json` on failure; the script surfaces
`title`, `detail` and any `invalidParams` (field name + reason) in its error
message.
