# synack-gui

Fill Synack's **Submit A Vulnerability** form by driving an already-open Firefox window
with `xdotool` (X11). Use it when the API route (`../synack-api`) is not an option, for
example when you want the draft to look exactly as if you had typed it, or the form has
a field the API does not expose.

It saves a **draft**. There is intentionally no helper for "Review and Submit"; submitting
is a human decision.

| File | Purpose |
|---|---|
| `synack_gui.sh` | Source it. `sg_init`, `sg_click`, `sg_paste_file`, `sg_upload`, `sg_scroll`, `sg_remove_attachment`, `sg_save_draft`, `sg_shot`, `sg_view` |
| `xwd2png.py` | `xwd` dump to PNG (no ImageMagick needed); used by `sg_shot` |
| `annotate_shot.py` | Put a payload / result / verdict banner above an evidence screenshot without touching the original pixels |

Requires `xdotool`, `xclip`, `xwd` (package `x11-apps`), `python3` with Pillow. Works with
old Pillow too (no `textlength` / `rounded_rectangle` calls).

## Quick start

```bash
export DISPLAY=:0                # your X display
source ./synack_gui.sh
sg_init                          # finds the Firefox window whose title contains "Synack"

sg_shot /tmp/now.png && sg_view /tmp/now.png /tmp/now_small.png   # look before you click
sg_click 400 300 1               # coordinates are WINDOW-relative
sg_paste_file title.txt          # fields are filled by paste, never by typing
sg_save_draft
```

Open the draft page first (`.../vulnerability/drafts/<id>`), choose the target and category
in the UI, then script the rest.

## Rules that save time

* **Paste, don't type.** `sg_paste_file` puts the file on the clipboard and sends Ctrl+V.
  Typing long text through xdotool is slow and drops characters. Keep one text file per field.
* **The UI lags by seconds.** Wait 3-7 s after a click before looking. If two screenshots in a
  row are identical, wait and look again; do not assume your click worked.
* **If nothing changes at all, check for a locked screen.** A locked GNOME session keeps
  returning the last frame of the window and swallows every click. A full-screen capture
  (`gnome-screenshot -f x.png`) shows it immediately. Do not type into the lock prompt; ask the
  user to unlock.
* **Scroll with the pointer in the right margin** (`sg_scroll` does this). Over a textarea the
  mouse wheel scrolls the textarea, not the page, and the page appears frozen.
* **Look cheaply.** `sg_shot` captures the Firefox window only; `sg_view` crops the sidebar
  and shrinks it to 60 %. One look after each group of actions, not after every click.
* **Layout shifts as content grows** (impact box, description, extra steps). Re-check button
  positions with a screenshot before clicking after you paste long text.
* **Asset picker:** filtering by a loose string can return nothing. Type the exact asset string,
  wait about 7 s, then click the checkbox of the single result.
* **Title limit is 127 characters.**
* **Validation steps:** one action per step. A step that mixes two actions is "nesting" and is
  rejected. Put a heading in each step (`## STEP 1 - what this proves`); the Preview tab
  renders it.
* **Per-step "Add IP/URL"** adds a type dropdown (URL is preselected) and an address field;
  click the field and paste the endpoint.
* **Attachments:** "Attach file" opens a GTK dialog named `File Upload`. `sg_upload` types the
  absolute path with Ctrl+L. To replace a file, hover its name, click the small **x** that
  appears (`sg_remove_attachment`), then upload the new one. Attachments are right-aligned, so
  the x of the last file in a row is a fixed distance from the window's right edge.
* **CVSS** is a block of metric buttons (CVSS 4.0 on the current form); click them in order and
  read "Estimated CVSS" at the bottom.
* **CVE/CWE field:** type the id, wait a few seconds, press Return. IDs it does not know may
  not stick; keep the CVE in the title/description as well.

## Evidence screenshots without Burp

When a screenshot of a tool is wanted and the GUI tool is awkward to drive, run the request
live in your own terminal window and capture that window instead:

```bash
gnome-terminal --title=EVID --geometry=128x36 -- bash run_case.sh   # prints the command, runs it, touches a done-file
# wait for the done-file, then:
xwd -id "$(xdotool search --name '^EVID$' | head -1)" -out t.xwd && python3 xwd2png.py t.xwd shot.png
```

* Show the exact command that ran (build it as a string, print it, then `eval` it), and filter
  noisy headers *inside the visible pipeline*, so the screenshot is honest.
* Keep the output shorter than the window; a long header block scrolls the command off the top.
* Let the script exit on its own so the window closes itself; never kill a shared
  `gnome-terminal-server`, it takes every terminal with it.
* `annotate_shot.py` then adds the payload/result banner above it. Say in the report that the
  banner is an annotation and the image is a terminal capture, not a tool screenshot.

## Safety

* Draft only. Review the draft on screen before anyone clicks submit.
* Never store the platform API token in these files or in the evidence images.
* Keep customer personal data out of the form text and screenshots.
