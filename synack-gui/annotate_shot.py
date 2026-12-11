#!/usr/bin/env python3
"""Add an annotation banner (step, title, payload, result, verdict) above an evidence screenshot.

The original pixels are never altered: the banner is a separate strip above them and a
footer states that the banner is an annotation. Works on old Pillow (no textlength /
rounded_rectangle).

example:
  annotate_shot.py --in raw/step3.png --out shots/step3.png --step "STEP 3" \
    --title "Server-side request to loopback answers" \
    --payload "param=http://127.0.0.1:8080/" \
    --result "21.07 s (valid = slow)" --verdict "INTERNAL SERVICE ANSWERS" --color green
"""
import argparse

from PIL import Image, ImageDraw, ImageFont

SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
COLORS = {"green": (80, 220, 120), "red": (255, 120, 110), "yellow": (240, 200, 90)}


def width(font, text):
    return font.getlength(text) if hasattr(font, "getlength") else font.getsize(text)[0]


def wrap(text, font, maxw):
    lines, line = [], ""
    for word in text.split(" "):
        trial = (line + " " + word).strip()
        if width(font, trial) <= maxw:
            line = trial
        else:
            lines.append(line)
            line = word
    lines.append(line)
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--in", dest="src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--step", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--payload", required=True)
    ap.add_argument("--result", required=True)
    ap.add_argument("--verdict", required=True)
    ap.add_argument("--color", choices=COLORS, default="green")
    ap.add_argument("--footer", default="Annotation (banner above) added by the tester. "
                                        "The output below is an unmodified screenshot.")
    a = ap.parse_args()

    col = COLORS[a.color]
    raw = Image.open(a.src).convert("RGB")
    w, h = raw.size
    f_title, f_payload, f_result, f_verdict, f_foot = (
        ImageFont.truetype(BOLD, 28), ImageFont.truetype(MONO, 22), ImageFont.truetype(SANS, 22),
        ImageFont.truetype(BOLD, 24), ImageFont.truetype(SANS, 18))
    payload_lines = wrap(a.payload, f_payload, w - 60)
    result_lines = wrap(a.result, f_result, w - 60)
    banner_h = 18 + 40 + 8 + 30 * len(payload_lines) + 8 + 30 * len(result_lines) + 16 + 44 + 14

    img = Image.new("RGB", (w, banner_h + h + 40), (18, 18, 24))
    d = ImageDraw.Draw(img)
    y = 16
    head = f"{a.step}"
    d.text((30, y), head, font=f_title, fill=(150, 150, 160))
    d.text((30 + width(f_title, head + "   "), y), a.title, font=f_title, fill=(235, 235, 235))
    y += 48
    for line in payload_lines:
        d.text((30, y), line, font=f_payload, fill=(150, 200, 255)); y += 30
    y += 8
    for line in result_lines:
        d.text((30, y), line, font=f_result, fill=(235, 235, 235)); y += 30
    y += 14
    tw = width(f_verdict, a.verdict)
    d.rectangle((30, y, 30 + tw + 36, y + 44), fill=tuple(int(c * 0.25) for c in col), outline=col)
    d.text((48, y + 8), a.verdict, font=f_verdict, fill=col)
    img.paste(raw, (0, banner_h))
    d.text((30, banner_h + h + 8), a.footer, font=f_foot, fill=(150, 150, 160))
    img.save(a.out)
    print(a.out, img.size)


if __name__ == "__main__":
    main()
