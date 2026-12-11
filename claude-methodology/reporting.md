# Reporting

Two outputs per finding, written from the same facts:

1. **Synack form fields**: one text file per field, pasted into the form
   (`form-filling.md`). Location: `<scratchpad>/synack_<ID>/`.
2. **Client report**: `report_<ID>_<slug>.md` in the engagement folder,
   six-section format (below). Used when the client or user wants a document.

Write the facts once in `findings_notes.md`, then derive both. Never put a
claim in a report that is not in the notes with evidence behind it.

## Synack rules to check first

Read the local copies in `~/synack-helpcenter/` (not in this repo):

- `vulnerability-standards.txt` (or `.pdf`): minimum criteria for the category you are
  about to pick (e.g. RXSS needs DOM access and a deliverable link, leaked
  credentials need source disclosure and a "username as Other" location,
  API keys need demonstrated impact, file upload needs a disallowed
  executable type that is retrievable unmodified).
- `general-acceptance-policies.txt` (or `.pdf`): whether the finding is unique,
  duplicate, an additional parameter/location, or shared code; how to write
  SPA/REST/SOAP locations (`#method=...` on the URL); CNAME and wildcard
  handling; one XXE per host; IDOR uniqueness by object + CRUD action.

Put the uniqueness reasoning in the notes and, when it is not obvious, one
sentence in the description.

## Before writing: the gate

Answer all of these in the notes. If any is "no", fix it or don't report.

- In scope? Exact host and path in `scope_real`, rules respected.
- Not a duplicate? Not on `accepted_vulns`; `synack-api.py categories` for
  the same category shows nothing matching (note the counts as dup risk).
- Reproducible now? Re-run the key request the same day as the draft.
- Control present? A request that should fail does fail (patched path,
  other object, bad host, closed port).
- Impact demonstrated, not asserted? Only claim what the evidence shows.
- Not on the usual rejected list for the program (missing headers, CORS
  without credentials, verbose errors, self-XSS, version disclosure...).
  Info-level items go in the notes, not in a submission.

## Synack form fields

| Field | Rules |
|---|---|
| Title | Max **127 chars**. `<Vuln class> in <component/page> allows <attacker> to <effect>`. Add the CVE in brackets if one applies. |
| Asset | The exact string from the target's asset list (filter with it, pick the single result). |
| Category | Pick the most specific Synack category (e.g. *SSRF-Limited*, *Sensitive Data Exposure*, *Reflected XSS*, *Access/Privacy Control Violation*). Check its dup count in the panel before committing; note it. |
| CWE / CVE | CWE id that matches the category (e.g. CWE-918 SSRF, CWE-639 IDOR, CWE-200 info disclosure). Repeat the CVE in title/description; the field may drop unknown ids. |
| Location | URL type, full URL of the vulnerable endpoint, no secrets in it. |
| Credentials | "N/A, unauthenticated" or the test account's role + username (never real user data). |
| Description | WHERE / HOW / WHY (see below). Finding-specific, no generic paragraphs about the class. |
| Impact | Only what the evidence shows, then the realistic ceiling, labelled as such. |
| Recommended fix | Concrete: vendor patch/version, config change, interim WAF/edge rule. Link the advisory. |
| CVSS | The form uses **CVSS 4.0** metric buttons. Score what you proved (e.g. blind SSRF with loopback reach is not VC:H). Read the "Estimated CVSS" and record the vector in the notes. |
| Validation steps | One action per step, plain sentences, no numbered sub-lists (the form flags "nested steps"). Each step: what to send, what to expect, what it proves. Attach evidence to the step it proves; at least one step needs an attachment. |

### Description: WHERE / HOW / WHY

```
WHERE: <endpoint/page/function> on <host>.
HOW:   <what was sent and what came back, in one or two sentences>.
WHY:   <why this is a vulnerability: which check is missing, what the
        intended behaviour is, the control that proves it (patched build,
        other object refused, vendor fix commit)>.
```

Add root cause from public source / vendor advisory when you have it
(file, method, fix commit). Keep it short; the steps carry the detail.

### Impact rules

- State the attacker (anonymous / role) and the victim (organisation / role).
- List exactly what was obtained or reachable. Name data types, not "all data".
- Say what was **not** obtained or not tested (e.g. "no response bodies, no
  internal hosts beyond loopback were tested").
- One sentence on the ceiling if conditions change, clearly marked as
  potential, with what would confirm it.

### Access control / IDOR policy (Synack ACV)

Synack VO enforces these for Access / Privacy Control Violation:

- Declare **Attacker** (role + test credentials) and **Victim** (role +
  credentials, or "anonymous access to protected endpoint").
- Explain why the attacker should not reach the object (role matrix, control
  object refused, vendor fix).
- Title format: `IDOR on <location> on <param> - CRUD: <C/R/U/D>`.
- If the object id is complex (UUID/GUID), show how an attacker obtains it in
  the app, or it is low impact.
- Verify permissions before and during testing (double verification).
- If the "victim" role legitimately has access (e.g. Guest has View), it is
  not an IDOR: reframe as Sensitive Data Exposure / misconfiguration.

## Client report format (six sections)

`report_<ID>_<slug>.md`:

```
# <Client app> - External Assessment (<auth context>)

## Engagement details
- Scope tested, date, method (black-box, no credentials...), tools used.

## Risk summary
| F# | Title | Severity | Status |

## Finding F01: <title>
**Severity:** / **Status:** / **CVSS 3.1 or 4.0:** vector + score / **Affected Asset:** URL

### 1. Subject        one or two plain-language sentences for a manager
### 2. Observations   bullet facts only: requests, codes, timings, ids, dates (UTC)
### 3. Description    mechanism + root cause + why it is exploitable
### 4. Impact         demonstrated impact, explicit limits, ceiling
### 5. Recommendation numbered: patch, interim mitigation, hardening
### 6. Proof of Concept (PoC)   steps with exact requests (curl / raw HTTP) and expected output,
                                pointing at evidence_<ID>/ files
```

## Style

- Plain, specific, short sentences. No marketing words ("critical", "full
  takeover") unless proven.
- Times in UTC with date. Sizes, codes and timings as measured.
- Mask personal data: `5459****S`, `j***@domain`. Never include secrets
  that were found; describe them (type, location, length).
- English unless the user asks otherwise.

## Notes file entry template

```
### <ID> <short title> (<status: CANDIDATE / CONFIRMED / CLOSED / SUBMITTED>) - <date>
- Endpoint:
- Proof: (requests, counts, timings; raw files)
- Control:
- Impact: demonstrated / ceiling
- Dup check: accepted list, categories counts
- Next / decision needed:
```
