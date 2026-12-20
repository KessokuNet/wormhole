#!/usr/bin/env python3
"""Instantiate the Recursive variable font for the OG image.
Satori always renders the variable default instance and ignores
fontVariationSettings, so the axes must be baked in. The site
sets MONO=1 via --font-mono--font-variation-settings in
.css, so bake that: MONO=1 at the CSS weights.

Output: src/lib/og/fonts/recursive-mono-400.ttf and
recursive-mono-600.ttf (static TTFs, MONO=1).

Requires fontTools + brotli (see scripts/requirements-og.txt):

    python3 -m pip install -r scripts/requirements-og.txt
    python3 scripts/og-fonts.py
"""

from pathlib import Path

from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (
    ROOT
    / "node_modules/@fontsource-variable/recursive/files/recursive-latin-mono-normal.woff2"
)
OUT_DIR = ROOT / "src/lib/og/fonts"

OUT_DIR.mkdir(parents=True, exist_ok=True)

# The site engages the mono variation via
# --font-mono--font-variation-settings in global.css; bake
# MONO=1 so the OG image matches the landing hero. Weights
# stay true to the CSS (title 600, subtitle 400).
for weight in (400, 600):
    font = TTFont(SOURCE)
    instantiateVariableFont(
        font, {"MONO": 1, "wght": weight}, inplace=True, optimize=True
    )
    font.flavor = None
    out = OUT_DIR / f"recursive-mono-{weight}.ttf"
    font.save(out)
    print(f"og-fonts: wrote {out} ({out.stat().st_size} bytes)")
