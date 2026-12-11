# Filling the Synack form (draft only)

Tool: [`../synack-gui/`](../synack-gui/) (`synack_gui.sh`, xdotool + xclip +
xwd). Default route for putting a finding on the platform. The API route
(`synack-api.md`) is used only when the user asks for it.

**Never click "Review and Submit".** Save Draft, then hand over.

## Prerequisites

- The user has Firefox open on the Synack draft page
  (`.../vulnerability/drafts/<id>`), logged in, screen unlocked.
- Target and category already chosen in the UI (ask the user, or pick from
  the notes and confirm).
- Every text field prepared as a file in `<scratchpad>/synack_<ID>/`:
  `title.txt desc.md impact.md fix.md cwe.txt url.txt step1.txt ... stepN.txt`.
- Evidence files final (annotated, redacted), absolute paths known.

## Session start

```bash
export DISPLAY=:100            # the user's display; check with the user / `ls /tmp/.X11-unix`
source ~/SRT-CheatSheet/synack-gui/synack_gui.sh
sg_init                        # finds the Firefox window titled "...Synack..."; SG_WIN=<id> to override
sg_shot /tmp/s.png && sg_view /tmp/s.png /tmp/s_small.png    # look before the first click
```

Coordinates for `sg_click X Y` are **window-relative**. Read them off the
latest small screenshot (scale back up by the `sg_view` factor).

## Field order and gotchas

1. **Title**: click field, `sg_paste_file title.txt`. Max 127 chars.
2. **Asset**: type the exact asset string in the picker filter, wait ~7 s,
   click the checkbox of the single result.
3. **Category / subcategory**: check the duplicate counter it shows and note
   it in `findings_notes.md`.
4. **CWE / CVE**: type id, wait a few seconds, Return. Unknown ids may not
   stick.
5. **Location**: URL type, paste the endpoint.
6. **Credentials**: "N/A" for unauthenticated, otherwise the test role + user.
7. **Description / Impact / Recommended fix**: paste from files. Markdown
   renders in Preview.
8. **CVSS 4.0**: click the metric buttons in order, read "Estimated CVSS" at
   the bottom, compare with the notes.
9. **Validation steps**: one step per action. For each step:
   - paste `stepN.txt` (plain sentences, no numbered list inside a step,
     otherwise the "nested steps" warning appears);
   - "Add IP/URL" -> URL is preselected -> click the address field and paste;
   - "Attach file" (one link per step) -> GTK "File Upload" dialog ->
     `sg_upload X Y /abs/path` (Ctrl+L, path, Return). Several files line up
     in the same row; wait until the spinner disappears.
10. **Save Draft**: `sg_save_draft`, then a screenshot to confirm the saved
    state.

## Rules that save time

- **Paste, never type** long text (xdotool typing drops characters).
- **Wait 3-7 s** after clicks; the UI lags. If two screenshots match, wait and
  look again before assuming the click failed.
- **Re-screenshot after long pastes or "Add IP/URL"**: the layout shifts, and
  a click that lands in a step textarea pastes into the wrong place.
- **Scroll with `sg_scroll`** (pointer in the right margin); over a textarea
  the wheel scrolls the textarea, not the page.
- **Look cheaply**: window-only `sg_shot`, cropped/scaled `sg_view`; one look
  per group of actions, not per click. No full-screen shots unless checking
  for a lock screen.
- **Replace an attachment**: hover its name, click the small x
  (`sg_remove_attachment`), upload the new file.
- **Large uploads**: a ~50 MB mp4 takes about a minute; do not click Save
  Draft while a spinner is showing.
- **Deleting a step loses its attachments**; re-attach (e.g. the video) to
  another step.

## Hand-over message to the user

- Draft id and URL, title, category, CVSS vector/score.
- Steps and which file is attached to each.
- Anything not done (e.g. video not attached) and the duplicate risk counts.
- Reminder that it is a draft and they submit it.

Record the same in `findings_notes.md` ("Synack draft <id> filled ... SAVED
AS DRAFT ONLY, NOT SUBMITTED").
