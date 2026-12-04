#!/usr/bin/env python3
"""Generate IronDrive's logo, icons and banner from one definition.

Run from anywhere:  python3 scripts/build-brand.py
Needs: rsvg-convert, ImageMagick (magick), fontTools + brotli (for the wordmark).

Outputs
  static/favicon.svg, static/favicon.ico      browser tab icons
  static/apple-touch-icon.png                 iOS home screen (180, opaque)
  static/icons/icon-{192,512}.png             PWA icons (rounded tile)
  static/icons/maskable-{192,512}.png         PWA maskable icons (full bleed)
  static/manifest.json                        PWA manifest
  static/brand/mark.svg                       ingot mark, transparent
  static/brand/logo.svg, logo-dark.svg        mark + wordmark (light / dark bg)
  templates/partials/logo.html.tera           inline mark used in the app
  docs/brand/banner.{svg,png}                 README / social preview 1280x640
"""

import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
FONT = STATIC / "fonts" / "roboto-latin.woff2"

# Rust / iron-oxide palette.
RUST = {
    "bg_top": "#e2692f",
    "bg_mid": "#b7410e",
    "bg_bottom": "#7a2408",
    "shadow": "#3e1102",
}
INK = "#1d2129"  # wordmark on light backgrounds
INK_DARK = "#eef0f3"  # wordmark on dark backgrounds
THEME_COLOR = "#b7410e"


def ingot(uid, style):
    """The ingot with a keyhole, drawn in a 512x512 box.

    style "on_tile": cream ingot for a rust background.
    style "solid":   rust ingot for light or dark page backgrounds.
    """
    if style == "on_tile":
        c = dict(top0="#fbd9c3", top1="#f3b48e", top_edge="#f9cfb4",
                 front0="#fffaf5", front1="#f1d6c2", front_edge="#f8e6d8",
                 right="#e8c2a6", left="#fbeadf",
                 key0="#c64c18", key1="#86290a", key_edge="#9a330d")
    else:
        c = dict(top0="#f6a173", top1="#e7773f", top_edge="#ef8c58",
                 front0="#cf541c", front1="#a8390c", front_edge="#c44c17",
                 right="#8f2f0a", left="#dc6a33",
                 key0="#fff6ef", key1="#f5d9c6", key_edge="#f5d9c6")
    return f"""
  <defs>
    <linearGradient id="{uid}-front" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{c['front0']}"/><stop offset="1" stop-color="{c['front1']}"/>
    </linearGradient>
    <linearGradient id="{uid}-top" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{c['top0']}"/><stop offset="1" stop-color="{c['top1']}"/>
    </linearGradient>
    <linearGradient id="{uid}-key" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{c['key0']}"/><stop offset="1" stop-color="{c['key1']}"/>
    </linearGradient>
  </defs>
  <g stroke-linejoin="round" stroke-width="14">
    <path d="M172 138h168l38 72H134z" fill="url(#{uid}-top)" stroke="{c['top_edge']}"/>
    <path d="M134 210h244l34 150H100z" fill="url(#{uid}-front)" stroke="{c['front_edge']}"/>
    <path d="M378 210l34 150h-30l-28-150z" fill="{c['right']}" stroke="{c['right']}"/>
    <path d="M134 210l-34 150h30l28-150z" fill="{c['left']}" stroke="{c['left']}"/>
  </g>
  <circle cx="256" cy="272" r="31" fill="url(#{uid}-key)"/>
  <path d="M241 286h30l10 50h-50z" fill="url(#{uid}-key)" stroke="{c['key_edge']}" stroke-width="2" stroke-linejoin="round"/>"""


def tile_bg(uid, rounded=True):
    rx = ' rx="116"' if rounded else ""
    return f"""
  <defs>
    <linearGradient id="{uid}-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{RUST['bg_top']}"/><stop offset=".55" stop-color="{RUST['bg_mid']}"/><stop offset="1" stop-color="{RUST['bg_bottom']}"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512"{rx} fill="url(#{uid}-bg)"/>
  <ellipse cx="256" cy="380" rx="170" ry="18" fill="{RUST['shadow']}" opacity=".45"/>"""


def icon_svg(rounded=True, scale=1.0):
    """App icon: rust tile + cream ingot. `scale` shrinks the ingot (maskable)."""
    t = f"translate({256 * (1 - scale):.1f} {256 * (1 - scale):.1f}) scale({scale})"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">{tile_bg("t", rounded)}
  <g transform="{t}">{ingot("i", "on_tile")}
  </g>
</svg>
"""


# The ingot spans x 93..419, y 131..367 in its 512 box (strokes included).
MARK_VIEWBOX = "88 92 336 336"


def mark_svg(uid="m", extra_attrs=""):
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="{MARK_VIEWBOX}"{extra_attrs}>{ingot(uid, "solid")}
</svg>
"""


# ---------------------------------------------------------------------------
# Wordmark: "IronDrive" in Roboto Medium, converted to outlines so the SVG
# looks the same everywhere (no font needed by the viewer).
# ---------------------------------------------------------------------------

def wordmark_paths(text, size, weight=500):
    from fontTools.pens.svgPathPen import SVGPathPen
    from fontTools.pens.transformPen import TransformPen
    from fontTools.ttLib import TTFont
    from fontTools.varLib.instancer import instantiateVariableFont

    font = TTFont(FONT)
    if "fvar" in font:
        font = instantiateVariableFont(font, {"wght": weight})
    cmap = font.getBestCmap()
    glyphs = font.getGlyphSet()
    upm = font["head"].unitsPerEm
    hmtx = font["hmtx"]
    s = size / upm
    x = 0.0
    parts = []
    for ch in text:
        name = cmap[ord(ch)]
        pen = SVGPathPen(glyphs)
        glyphs[name].draw(TransformPen(pen, (s, 0, 0, -s, x, 0)))
        parts.append(pen.getCommands())
        x += hmtx[name][0] * s
    return parts, x


def logo_svg(dark=False):
    """Mark + wordmark. "Iron" in ink, "Drive" in rust."""
    size = 120
    parts, width = wordmark_paths("IronDrive", size)
    iron = " ".join(parts[:4])
    drive = " ".join(parts[4:])
    mark_h = 168
    gap = 28
    text_x = mark_h + gap
    baseline = 128
    total_w = text_x + width + 4
    ink = INK_DARK if dark else INK
    drive_color = "#ef7a43" if dark else THEME_COLOR
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w:.0f} {mark_h}" role="img" aria-label="IronDrive">
  <svg x="0" y="0" width="{mark_h}" height="{mark_h}" viewBox="{MARK_VIEWBOX}">{ingot("l", "solid")}
  </svg>
  <g transform="translate({text_x} {baseline})">
    <path d="{iron}" fill="{ink}"/>
    <path d="{drive}" fill="{drive_color}"/>
  </g>
</svg>
"""


def banner_svg():
    """1280x640 README / GitHub social preview."""
    parts, width = wordmark_paths("IronDrive", 132)
    tag_parts, tag_w = wordmark_paths("Self-hosted, encrypted file storage", 40, weight=400)
    icon = 300
    gap = 56
    block_w = icon + gap + max(width, tag_w)
    x0 = (1280 - block_w) / 2
    tx = x0 + icon + gap
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640">
  <defs>
    <linearGradient id="b-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#2a1610"/><stop offset="1" stop-color="#120a07"/>
    </linearGradient>
    <radialGradient id="b-glow" cx=".3" cy=".45" r=".6">
      <stop offset="0" stop-color="#b7410e" stop-opacity=".45"/><stop offset="1" stop-color="#b7410e" stop-opacity="0"/>
    </radialGradient>
    <pattern id="b-grid" width="40" height="40" patternUnits="userSpaceOnUse">
      <path d="M40 0H0v40" fill="none" stroke="#ffffff" stroke-opacity=".04"/>
    </pattern>
  </defs>
  <rect width="1280" height="640" fill="url(#b-bg)"/>
  <rect width="1280" height="640" fill="url(#b-grid)"/>
  <rect width="1280" height="640" fill="url(#b-glow)"/>
  <svg x="{x0:.0f}" y="{(640 - icon) / 2:.0f}" width="{icon}" height="{icon}" viewBox="0 0 512 512">{tile_bg("bt")}
    {ingot("bi", "on_tile")}
  </svg>
  <g transform="translate({tx:.0f} 330)">
    <path d="{' '.join(parts[:4])}" fill="#f6f1ee"/>
    <path d="{' '.join(parts[4:])}" fill="#ef7a43"/>
  </g>
  <g transform="translate({tx + 4:.0f} 398)">
    <path d="{' '.join(tag_parts)}" fill="#c9b8ae"/>
  </g>
</svg>
"""


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print("wrote", path.relative_to(ROOT))


def render(svg_path, png_path, w, h=None):
    png_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["rsvg-convert", "-w", str(w)]
    if h:
        cmd += ["-h", str(h)]
    subprocess.run(cmd + [str(svg_path), "-o", str(png_path)], check=True)
    # Strip metadata and squeeze the PNG a little.
    subprocess.run(["magick", str(png_path), "-strip", "-define", "png:compression-level=9",
                    str(png_path)], check=True)
    print("wrote", png_path.relative_to(ROOT))


def main():
    brand = STATIC / "brand"
    icons = STATIC / "icons"
    tmp = ROOT / "target" / "brand"
    tmp.mkdir(parents=True, exist_ok=True)

    # Source SVGs.
    write(STATIC / "favicon.svg", icon_svg())
    write(brand / "mark.svg", mark_svg())
    write(brand / "logo.svg", logo_svg())
    write(brand / "logo-dark.svg", logo_svg(dark=True))
    write(ROOT / "docs" / "brand" / "banner.svg", banner_svg())

    # Inline mark for the app header (theme-independent rust colours).
    inline = mark_svg("hdr", ' class="w-8 h-8 shrink-0" aria-hidden="true" focusable="false"')
    write(ROOT / "templates" / "partials" / "logo.html.tera",
          "{# Generated by scripts/build-brand.py; edit the script, not this file. #}\n" + inline)

    # Raster icons.
    square = tmp / "square.svg"
    square.write_text(icon_svg(rounded=False))
    maskable = tmp / "maskable.svg"
    maskable.write_text(icon_svg(rounded=False, scale=0.78))  # keep inside the 80% safe zone

    render(STATIC / "favicon.svg", icons / "icon-192.png", 192)
    render(STATIC / "favicon.svg", icons / "icon-512.png", 512)
    render(maskable, icons / "maskable-192.png", 192)
    render(maskable, icons / "maskable-512.png", 512)
    render(square, STATIC / "apple-touch-icon.png", 180)
    render(ROOT / "docs" / "brand" / "banner.svg", ROOT / "docs" / "brand" / "banner.png", 1280, 640)
    render(brand / "logo.svg", ROOT / "docs" / "brand" / "logo.png", 960)

    sizes = []
    for s in (16, 32, 48):
        p = tmp / f"fav-{s}.png"
        subprocess.run(["rsvg-convert", "-w", str(s), str(STATIC / "favicon.svg"), "-o", str(p)],
                       check=True)
        sizes.append(str(p))
    subprocess.run(["magick", *sizes, str(STATIC / "favicon.ico")], check=True)
    print("wrote static/favicon.ico")

    manifest = {
        "name": "IronDrive",
        "short_name": "IronDrive",
        "description": "Self-hosted, encrypted file storage",
        "start_url": "/files",
        "scope": "/",
        "display": "standalone",
        "background_color": "#f6f3f1",
        "theme_color": THEME_COLOR,
        "icons": [
            {"src": "/static/icons/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/static/icons/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {"src": "/static/icons/maskable-192.png", "sizes": "192x192", "type": "image/png",
             "purpose": "maskable"},
            {"src": "/static/icons/maskable-512.png", "sizes": "512x512", "type": "image/png",
             "purpose": "maskable"},
            {"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
        ],
    }
    write(STATIC / "manifest.json", json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
