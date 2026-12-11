# Evidence: captures, screenshots, videos

Order of preference: **raw capture** (always) -> **terminal screenshot** of the
same request run live -> **annotated** screenshot -> **replay video** (only
when the chain has several steps or the user asks).

## 1. Raw captures (always)

One file per request in `evidence_<ID>/`, numbered and named for what it
shows, with the verdict in the name:

```
evidence_F01/01_guest_page_runs.txt
evidence_F01/02_candidate_8080_root_VALID.txt
evidence_F01/03_candidate_8080_404path_INVALID.txt
```

Each file holds: UTC date, the exact command, request line + relevant
headers, response status + headers + body (trimmed), `time_total`.

```bash
{ date -u; echo; echo "\$ $CMD"; echo; eval "$CMD"; } > evidence_F01/01_x.txt 2>&1
# with CMD like:
CMD="curl -sS -m 60 -A 'Mozilla/5.0' -D - -w '\ntime_total: %{time_total}s\n' 'https://host/path?x=1'"
```

- Always capture the **control** next to the positive.
- For blind bugs keep the OOB log (interactsh output with the unique id,
  source IP, UTC time) and timings for several runs.
- Strip cookies/tokens from captures. Redact PII before the file is saved
  anywhere it could be uploaded.

## 2. Terminal screenshots (instead of Burp)

Run the evidence request live in its own terminal window and capture only
that window. The screenshot then shows the real command and real output.

Runner pattern (`case.sh <evidence_file> <done_file>`):

```bash
#!/bin/bash
EV="$1"; DONE="$2"
URL="https://host$(grep -m1 '^GET ' "$EV" | awk '{print $2}')"
FILTER="tr -d '\\r' | grep -viE '^(set-cookie|content-security|permissions-policy|report-to|nel|alt-svc|cf-|via:|x-cache)' | cat -s | cut -c1-110"
CMD="curl -sS -m 60 -A 'Mozilla/5.0' -D - -w '\ntime_total: %{time_total}s\n' '$URL' | $FILTER"
clear
printf '\033[1;32m$\033[0m date -u\n'; date -u
printf '\n\033[1;32m$\033[0m %s\n\n' "$CMD"     # show the exact command, filter included
eval "$CMD"
echo; touch "$DONE"; sleep 10                   # window closes by itself
```

Capture:

```bash
gnome-terminal --title=EVID --geometry=128x36 -- bash case.sh evidence_F01/01_x.txt /tmp/done01
# wait until /tmp/done01 exists, then:
xwd -id "$(xdotool search --name '^EVID$' | head -1)" -out t.xwd
python3 ~/SRT-CheatSheet/synack-gui/xwd2png.py t.xwd screenshots_raw/F01_01_x.png
```

- The header filter runs **inside the visible pipeline**, so the image is
  honest about what was removed.
- Keep output shorter than the window (the command must stay visible).
- Never kill a shared `gnome-terminal-server`; let the script exit.
- If captures come back identical/frozen, check for a locked screen
  (`gnome-screenshot -f full.png`) and ask the user to unlock. Never type
  into a lock prompt.

## 3. Annotation banners

Add a payload / result / verdict strip **above** the unmodified capture:

```bash
python3 ~/SRT-CheatSheet/synack-gui/annotate_shot.py \
  --in screenshots_raw/F01_02.png --out screenshots/F01_02.png \
  --step "STEP 2" --title "Loopback service answers" \
  --payload "openSsoLoginURL=http://127.0.0.1:8080/" \
  --result "21.07 s (valid = slow)" --verdict "INTERNAL SERVICE ANSWERS" --color green
```

Colors: green = positive proof, red = control/negative, yellow = calibration.
Keep `screenshots_raw/` (originals) next to `screenshots/` (annotated).

## 4. Document evidence (PDFs, files)

- Extract text with `pdftotext -f N -l N file.pdf -` into the capture file.
- Render the relevant page (`pdftoppm -f N -l N -r 110 -png`) and crop to the
  marking/footer; redact names/IDs of private individuals with solid boxes
  before saving.

## 5. Replay videos

Only for multi-step chains or when asked. It is a **rendering of the
captured evidence**, not a screen recording; say so on the first card, in
the step text and in the report.

1. Build frames with Pillow at 1920x1080: a title card (finding, endpoint,
   attacker/victim, "rendering of captured evidence"), one slide per evidence
   image with a caption bar (`STEP n` + one sentence), a result card.
   Hold each slide 4-7 s; 8-frame crossfades; symlink repeated frames.
2. Encode with GStreamer (no ffmpeg on this host; no `x264enc`, no `vp9parse`):

```bash
# MP4 (MJPEG in QuickTime) - plays everywhere, larger
gst-launch-1.0 multifilesrc location=frames/%05d.png index=0 caps="image/png,framerate=15/1" \
  ! pngdec ! videoconvert ! videoscale ! video/x-raw,width=1280,height=720 \
  ! videorate ! video/x-raw,framerate=5/1 ! jpegenc quality=55 ! qtmux ! filesink location=F01_replay.mp4

# WebM (VP9) - much smaller
gst-launch-1.0 multifilesrc location=frames/%05d.png index=0 caps="image/png,framerate=15/1" \
  ! pngdec ! videoconvert ! vp9enc deadline=1 cpu-used=8 ! webmmux ! filesink location=F01_replay.webm
```

Run encodes in the background and wait for the process to finish; check the
file plays (`gst-discoverer-1.0 file`). A 60 s MJPEG mp4 is ~50 MB and takes
about a minute to upload on the form.

## Redaction checklist (before anything is attached)

- No cookies, bearer tokens, API keys, session ids, platform token.
- No real customer names, NIF/DNI, e-mails, phone numbers, account numbers:
  mask or box them.
- Found secrets described, not shown (or first/last 2 chars only).
- File names carry no personal data.
