#!/usr/bin/env python3
"""Render the share card from the public exposure and heartbeat snapshots."""

import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / "docs" / "api"
OUTPUT = ROOT / "frontend" / "og-card.png"

PAPER = "#f6f4ef"
WHITE = "#ffffff"
BORDER = "#e5e0d5"
INK = "#161616"
MUTED = "#5c584f"
GREEN = "#15803d"
AMBER = "#d97706"
RED = "#b91c1c"


def snapshot(name):
    try:
        return json.loads((API / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def font(size, bold=False):
    # Only use repository-local font files; Pillow embeds a scalable fallback.
    names = ("Arial Bold.ttf", "DejaVuSans-Bold.ttf") if bold else ("Arial.ttf", "DejaVuSans.ttf")
    for name in names:
        path = ROOT / "frontend" / "fonts" / name
        if path.is_file():
            return ImageFont.truetype(str(path), size), 0
    return ImageFont.load_default(size=size), int(bold and size >= 24)


def generate():
    exposure = snapshot("exposure.json").get("global_summary", {})
    heartbeat = snapshot("live-heartbeat.json")
    exposed = exposure.get("exposed_pct", 35.90)
    exposed_btc = exposure.get("exposed_btc", 7_222_124.85)
    segments = [
        (exposure.get("secure_pct", 64.10), GREEN, "Hidden at rest"),
        (exposure.get("exposed_reuse_pct", 26.30), AMBER, "Reused / P2PK"),
        (exposure.get("exposed_structural_pct", 9.60), RED, "Exposed by design"),
    ]
    btc_watches = heartbeat.get("block_scan_watches", heartbeat.get("btc_watches", 43053))
    eth_watches = heartbeat.get("eth_watches", 8)
    flagged = heartbeat.get("flagged_wakeups_24h", 0)
    status = "Flagged moves need review" if flagged else "No credible key-break signal"
    status_color = RED if flagged else GREEN

    image = Image.new("RGB", (1200, 630), PAPER)
    draw = ImageDraw.Draw(image)

    def label(x, y, value, size, color=INK, bold=False, max_width=None, anchor="lt"):
        face, stroke = font(size, bold)
        while max_width and draw.textlength(value, font=face) + 2 * stroke > max_width:
            size -= 1
            face, stroke = font(size, bold)
        draw.text((x, y), value, fill=color, font=face, stroke_width=stroke, anchor=anchor)

    # Editorial masthead, with a small two-colour canary signature.
    draw.rounded_rectangle((48, 38, 54, 72), radius=3, fill=AMBER)
    draw.rounded_rectangle((58, 38, 64, 72), radius=3, fill=GREEN)
    label(77, 43, "CRYPTO CANARY", 25, bold=True)
    draw.rounded_rectangle((808, 33, 1152, 76), radius=21, fill=WHITE, outline=BORDER, width=2)
    draw.ellipse((827, 50, 837, 60), fill=GREEN)
    label(849, 47, "LIVE · REAL-TIME BLOCK MONITOR", 17, GREEN, bold=True, max_width=286)

    label(48, 100, "Real-time Bitcoin & Ethereum", 56, bold=True, max_width=1104)
    label(48, 165, "key-compromise monitor", 56, bold=True, max_width=1104)
    label(49, 242, "Classify old wallets waking up on every block and track global public-key exposure.",
          25, MUTED, max_width=1102)

    # Equal-width synthesis cards with clear metric hierarchy.
    for left, right in ((48, 588), (608, 1152)):
        draw.rounded_rectangle((left, 292, right, 558), radius=12, fill=WHITE, outline=BORDER, width=2)
    label(72, 314, "LIVE STATUS", 19, MUTED, bold=True)
    draw.ellipse((73, 355, 91, 373), fill=status_color)
    label(103, 350, status, 30, status_color, bold=True, max_width=459)
    draw.line((72, 394, 564, 394), fill=BORDER, width=2)
    label(72, 414, f"{btc_watches:,} BTC · {eth_watches:,} ETH watched", 27, bold=True, max_width=492)
    label(72, 463, "Every new block classified", 22, MUTED)
    label(72, 504, "Forensic verdicts for Patoshi, P2PK, vaults, burns", 20, MUTED, max_width=492)

    label(632, 314, "EXPOSED BITCOIN", 19, MUTED, bold=True)
    label(632, 348, f"{exposed:.2f}% exposed · {exposed_btc / 1_000_000:.2f}M BTC",
          34, bold=True, max_width=496)
    bar_x, bar_y, bar_width = 632, 398, 496
    total = sum(value for value, _, _ in segments)
    offset = 0
    for value, color, _ in segments:
        end = offset + value
        draw.rectangle((bar_x + round(offset / total * bar_width), bar_y,
                        bar_x + round(end / total * bar_width) - 1, bar_y + 20), fill=color)
        offset = end
    for index, (value, color, title) in enumerate(segments):
        y = 439 + index * 34
        draw.rounded_rectangle((632, y + 1, 647, y + 16), radius=3, fill=color)
        label(659, y, f"{value:.2f}%", 20, bold=True)
        label(750, y, title, 20, MUTED)

    draw.line((48, 580, 1152, 580), fill=BORDER, width=2)
    label(48, 596, "jconorgrogan.github.io/crypto-canary", 18, MUTED, bold=True)
    label(1152, 596, "Created by @jconorgrogan · Open source (MIT)", 18, MUTED, anchor="rt")

    image.save(OUTPUT, format="PNG", optimize=True)
    size = OUTPUT.stat().st_size
    if size >= 160_000:
        # Solid editorial colours hold up well with a lossless-looking palette.
        image.quantize(colors=256).save(OUTPUT, format="PNG", optimize=True)
        size = OUTPUT.stat().st_size
    if size >= 160_000:
        raise ValueError(f"Share card exceeds 160 KB: {size:,} bytes")
    print(f"Generated {OUTPUT.relative_to(ROOT)} (1200x630, {size:,} bytes).")


if __name__ == "__main__":
    generate()
