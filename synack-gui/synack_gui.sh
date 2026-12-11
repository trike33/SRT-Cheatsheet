#!/usr/bin/env bash
# synack_gui.sh - source me.
#
# xdotool helpers for filling Synack's "Submit A Vulnerability" form in an
# ALREADY OPEN Firefox window (X11). All coordinates are relative to the top-left
# of the Firefox window, so they survive moving the window.
#
#   source synack_gui.sh
#   sg_init                       # find the window, read its geometry
#   sg_click 400 300 1            # click, then wait 1 s
#   sg_paste_file title.txt       # paste a file's content into the focused field
#   sg_upload 1370 557 /abs/evidence.png
#   sg_save_draft
#
# There is deliberately NO helper for "Review and Submit". Submitting is a
# human decision: click it yourself, or write the click explicitly.
#
# Requires: xdotool, xclip, xwd (x11-apps), python3 + Pillow (for sg_shot).

SG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Locate the Synack Firefox window and read its position/size.
# Override with SG_WIN=<window id> if the auto-detection picks the wrong one.
sg_init() {
  export DISPLAY="${DISPLAY:-:0}"
  SG_WIN="${SG_WIN:-$(xdotool search --onlyvisible --name 'Synack.*Mozilla Firefox' | head -1)}"
  if [ -z "$SG_WIN" ]; then
    echo "sg_init: no visible Firefox window with 'Synack' in its title (set SG_WIN=<id>)" >&2
    return 1
  fi
  eval "$(xdotool getwindowgeometry --shell "$SG_WIN")"   # sets X Y WIDTH HEIGHT
  SG_X=$X; SG_Y=$Y; SG_W=$WIDTH; SG_H=$HEIGHT
  echo "synack window $SG_WIN at ${SG_X},${SG_Y} size ${SG_W}x${SG_H} on $DISPLAY"
}

sg_activate() { xdotool windowactivate --sync "$SG_WIN"; sleep 0.8; }

# sg_click X Y [SLEEP]   window-relative click
sg_click() { xdotool mousemove $((SG_X + $1)) $((SG_Y + $2)); sleep 0.2; xdotool click 1; sleep "${3:-0.6}"; }

# sg_hover X Y [SLEEP]   window-relative hover (attachment "x" buttons only show on hover)
sg_hover() { xdotool mousemove $((SG_X + $1)) $((SG_Y + $2)); sleep "${3:-1.5}"; }

# sg_scroll up|down N
# The pointer is parked in the empty right margin. Over a textarea the wheel is
# swallowed by the textarea and the page does not move.
sg_scroll() {
  local btn=5; [ "$1" = up ] && btn=4
  xdotool mousemove $((SG_X + SG_W - 150)) $((SG_Y + SG_H / 2))
  xdotool click --repeat "${2:-1}" --delay 40 "$btn"
  sleep 0.8
}

# Paste via the clipboard. Typing long text with xdotool is slow and drops characters.
sg_paste()      { printf %s "$1" | xclip -selection clipboard; sleep 0.3; xdotool key ctrl+v; sleep 0.8; }
sg_paste_file() { xclip -selection clipboard < "$1"; sleep 0.3; xdotool key ctrl+v; sleep 1; }

# sg_upload X Y /abs/path/file
# Click an "Attach file" link, wait for the GTK file dialog, type the path, Enter.
sg_upload() {
  local W
  sg_activate
  sg_click "$1" "$2" 0.5
  for _ in $(seq 1 24); do
    W=$(xdotool search --onlyvisible --name 'File Upload' | head -1)
    [ -n "$W" ] && break
    sleep 0.5
  done
  [ -z "$W" ] && { echo "sg_upload: file dialog did not open" >&2; return 1; }
  xdotool windowfocus "$W"; sleep 0.8
  xdotool key ctrl+l; sleep 0.6
  xdotool type --delay 12 "$3"; sleep 0.5
  xdotool key Return; sleep 6
  sg_activate; sleep 1.5
}

# sg_remove_attachment HOVER_X Y [CLOSE_X]
# Attachments are right-aligned, so the "x" of the LAST file in a row sits at a
# fixed offset from the right edge. Hover first, then click the x.
sg_remove_attachment() { sg_hover "$1" "$2"; sg_click "${3:-$((SG_W - 568))}" "$2" 2.5; }

# Draft button is bottom-left of the sticky footer.
sg_save_draft() { sg_click 353 $((SG_H - 35)) 3; sleep 3; }

# sg_shot OUT.png   window-only screenshot (not the whole desktop)
sg_shot() {
  local tmp; tmp="$(mktemp --suffix=.xwd)"
  xwd -id "$SG_WIN" -silent -out "$tmp" && python3 -I "$SG_DIR/xwd2png.py" "$tmp" "$1" >/dev/null
  rm -f "$tmp"
}

# sg_view IN.png OUT.png [SCALE_PERCENT]   crop away the sidebar and shrink, so a look costs few tokens
sg_view() {
  python3 -I - "$1" "$2" "${3:-60}" <<'PY'
import sys
from PIL import Image
src, dst, pct = sys.argv[1], sys.argv[2], int(sys.argv[3])
im = Image.open(src).convert("RGB"); w, h = im.size
im = im.crop((240, 115, w, h))
im.resize((im.width * pct // 100, im.height * pct // 100)).save(dst)
PY
}
