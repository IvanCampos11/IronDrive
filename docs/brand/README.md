# IronDrive brand assets

Everything here and the icons under `static/` come from one script:

```sh
python3 scripts/build-brand.py
```

Edit the script (shapes and colours live at the top), not the generated files.
It needs `rsvg-convert`, ImageMagick and Python's `fontTools` + `brotli`.

| File | Use |
|------|-----|
| `static/brand/mark.svg` | The ingot on its own, transparent |
| `static/brand/logo.svg` / `logo-dark.svg` | Mark + wordmark for light / dark backgrounds |
| `static/favicon.svg`, `static/favicon.ico` | Browser tabs |
| `static/apple-touch-icon.png` | iOS home screen |
| `static/icons/icon-*.png`, `maskable-*.png` | Installed-app icons (see `static/manifest.json`) |
| `docs/brand/banner.png` | README header and GitHub social preview (Settings › Social preview) |
| `docs/brand/logo.png` | Logo as a PNG for places that don't take SVG |

## Colours

| | Hex | |
|-|-----|-|
| Rust | `#b7410e` | Primary, light theme |
| Ember | `#e2692f` | Gradient highlight |
| Oxide | `#7a2408` | Gradient shadow |
| Peach | `#ffb594` | Primary, dark theme |
| Ink | `#211b18` | Text |

The wordmark is Roboto Medium, converted to outlines.
