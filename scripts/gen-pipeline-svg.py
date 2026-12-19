#!/usr/bin/env python3
"""Draw assets/pipeline.svg (the README's CI/CD diagram) from site/lib/pipeline.json, the same data as the home page.

Logos are inlined as nested <svg> elements because GitHub drops external references in images. PNG-only logos are
shown as name chips, like tools without a logo. Run: python3 scripts/gen-pipeline-svg.py
"""
import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
LOGOS = ROOT / 'site/public/logos'
INK, PAPER, BG, MUTED, LINE, CANARY, RED, OK = '#15130f', '#fbf9f4', '#f3efe6', '#5f584c', '#c9c2b4', '#f2c230', '#c2361d', '#2f6b4f'
SANS = "font-family=\"'IBM Plex Sans', ui-sans-serif, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif\""
MONO = "font-family=\"'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\""
W, PAD, GAP, CARD_H, STEP = 1200, 32, 26, 150, .55


def wrap(text, width_px, char_px):
    lines, cur = [], ''
    for word in text.split():
        if cur and (len(cur) + 1 + len(word)) * char_px > width_px:
            lines.append(cur)
            cur = word
        else:
            cur = f'{cur} {word}'.strip()
    return lines + [cur] if cur else lines


SYMBOLS = {}  # logo file -> (symbol markup, aspect ratio, id); each logo is defined once and placed with <use>


def logo(name, x, y, h):
    """Return (markup, width) for an inline logo, or None when there is no SVG for it."""
    path = LOGOS / name
    if path.suffix != '.svg':
        return None
    if name not in SYMBOLS:
        src = path.read_text()
        vb = [float(v) for v in re.search(r'viewBox="([^"]+)"', src).group(1).split()]
        uid = 'l' + re.sub(r'\W', '', path.stem)
        attrs = ' '.join(re.findall(r'\s(fill(?:-rule)?="[^"]*")', re.search(r'<svg[^>]*>', src).group(0)))
        body = re.sub(r'^.*?<svg[^>]*>|</svg>\s*$', '', src, flags=re.S)
        # several logos share ids like linearGradient-1; prefix them so one logo's gradient can't paint another
        body = re.sub(r'(id="|url\(#|href="#)', lambda m: f'{m.group(1)}{uid}-', body)
        SYMBOLS[name] = (f'<symbol id="{uid}" viewBox="{" ".join(map(str, vb))}" {attrs}>{body}</symbol>', vb[2] / vb[3], uid)
    _, ratio, uid = SYMBOLS[name]
    w = min(h * ratio, 40)
    return f'<use href="#{uid}" x="{x:.1f}" y="{y}" width="{w:.1f}" height="{h}"/>', w


def main():
    lanes = json.loads((ROOT / 'site/lib/pipeline.json').read_text())
    total = max(l['start'] + len(l['items']) for l in lanes)
    cycle = total * STEP + 5
    out, wires, y = [], [], 108
    inner = W - 2 * PAD
    for lane in lanes:
        out.append(f'<text x="{PAD}" y="{y}" {SANS} font-size="17" font-weight="700" fill="{INK}">{escape(lane["t"])}</text>')
        out.append(f'<text x="{PAD + 9.6 * len(lane["t"]) + 14:.0f}" y="{y}" {MONO} font-size="11" fill="{MUTED}" letter-spacing="1">ON {escape(lane["when"].upper())}</text>')
        y += 16
        weights = [.8 if 'gate' in i else 1 for i in lane['items']]
        unit = (inner - GAP * (len(weights) - 1)) / sum(weights)
        ws = [unit * k for k in weights]
        xs = [PAD + sum(ws[:n]) + GAP * n for n in range(len(ws))]
        cards = {n: card(item, xs[n], y, ws[n]) for n, item in enumerate(lane['items']) if 'gate' not in item}
        ch = max([CARD_H] + [bottom - y + 14 for _, bottom in cards.values()])  # the tallest card sets the lane
        for n, item in enumerate(lane['items']):
            x, w = xs[n], ws[n]
            if n:
                wy = y + (ch / 2 if 'gate' in item else 38)
                x0, x1 = x - GAP + 2, x - 4
                out.append(f'<line x1="{x0:.1f}" y1="{wy}" x2="{x1 - 4:.1f}" y2="{wy}" stroke="{INK}" stroke-width="2"/>'
                           f'<path d="M{x1 - 6:.1f} {wy - 4}l6 4-6 4z" fill="{INK}"/>')
                wires.append((x0, x1 - 6, wy, lane['start'] + n))
            if 'gate' in item:
                gy = y + ch / 2
                lines = wrap(item['gate'], w - 50, 6.9)
                gh = 22 + 15 * len(lines)
                out.append(f'<rect x="{x:.1f}" y="{gy - gh / 2:.1f}" width="{w:.1f}" height="{gh}" rx="10" fill="#fff" stroke="{RED}" stroke-width="2"/>')
                out.append(check(x + 20, gy))
                for i, line in enumerate(lines):
                    out.append(f'<text x="{x + 38:.1f}" y="{gy - 7.5 * (len(lines) - 1) + 15 * i + 4:.1f}" {MONO} font-size="11" font-weight="700" fill="{INK}">{escape(line)}</text>')
            else:
                out.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="{ch}" rx="8" fill="#fff" stroke="{INK}" stroke-width="2"/>')
                out.extend(cards[n][0])
        y += ch + 30
        if lane is not lanes[-1]:
            out.append(f'<line x1="{PAD}" y1="{y - 6}" x2="{W - PAD}" y2="{y - 6}" stroke="{LINE}" stroke-width="2" stroke-dasharray="7 6"/>')
            y += 36
    h = y + 20
    # one canary packet per wire, all on the same cycle; the delay puts them in pipeline order
    packets = ''.join(f'<line class="pk" style="animation-delay:{(k - .3) * STEP:.2f}s" x1="{x0:.1f}" y1="{wy}" x2="{x1:.1f}" y2="{wy}"/>' for x0, x1, wy, k in wires)
    pct = .3 * STEP / cycle * 100
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{W}" height="{h:.0f}" viewBox="0 0 {W} {h:.0f}" role="img" aria-labelledby="t d">
<title id="t">Holdfast CI/CD pipeline</title>
<desc id="d">Generated from site/lib/pipeline.json by scripts/gen-pipeline-svg.py. {escape(" / ".join(l["t"] + ": " + ", ".join(i.get("t", i.get("gate")) for i in l["items"]) for l in lanes))}</desc>
<style>.pk{{fill:none;stroke:{CANARY};stroke-width:6;stroke-linecap:round;stroke-dasharray:4 400;stroke-dashoffset:4;animation:pk {cycle:.2f}s linear infinite both}}@keyframes pk{{0%{{stroke-dashoffset:4}}{pct:.2f}%,100%{{stroke-dashoffset:-30}}}}@media (prefers-reduced-motion:reduce){{.pk{{display:none}}}}</style>
<defs>{''.join(v[0] for v in SYMBOLS.values())}</defs>
<rect x="1" y="1" width="{W - 2}" height="{h - 2:.0f}" rx="14" fill="{PAPER}" stroke="{INK}" stroke-width="2"/>
<text x="{PAD}" y="52" {MONO} font-size="12" font-weight="700" fill="{MUTED}" letter-spacing="3">HOLDFAST</text>
<text x="{PAD + 100}" y="53" {SANS} font-size="22" font-weight="700" fill="{INK}">CI/CD pipeline</text>
<text x="{W - PAD}" y="52" {MONO} font-size="11" fill="{MUTED}" text-anchor="end">.github/workflows · actions pinned by SHA · harden-runner · least-privilege tokens</text>
<line x1="{PAD}" y1="72" x2="{W - PAD}" y2="72" stroke="{INK}" stroke-width="2"/>
{chr(10).join(out)}
{packets}
</svg>
'''
    (ROOT / 'assets/pipeline.svg').write_text(svg)


def card(item, x, y, w):
    """Markup for a stage card's contents and the y its last line ends at."""
    out = []
    lx, ly, right = x + 12, y + 12, x + w - 10
    for tool in item['tools']:
        drawn = logo(tool[1], lx, ly, 24) if len(tool) > 1 else None
        if drawn:
            out.append(drawn[0])
            lx += drawn[1] + 6
            continue
        cw = 6.4 * len(tool[0]) + 9
        if lx > x + 12 and lx + cw > right:
            lx, ly = x + 12, ly + 24
        out.append(f'<rect x="{lx:.1f}" y="{ly + 3}" width="{cw:.1f}" height="19" rx="4" fill="{BG}" stroke="{INK}" stroke-width="1.5"/>'
                   f'<text x="{lx + 4.5:.1f}" y="{ly + 16.5}" {MONO} font-size="10.5" font-weight="700" fill="{INK}">{escape(tool[0])}</text>')
        lx += cw + 5
    ty = ly + 46
    out.append(check(x + 20, ty - 5, 8) + f'<text x="{x + 33:.1f}" y="{ty}" {SANS} font-size="13.5" font-weight="700" fill="{INK}">{escape(item["t"])}</text>')
    tools = wrap(' · '.join(t[0] for t in item['tools']), w - 24, 6.4)
    for i, line in enumerate(tools):
        out.append(f'<text x="{x + 12:.1f}" y="{ty + 17 + 13 * i}" {MONO} font-size="10.5" fill="{MUTED}">{escape(line)}</text>')
    desc = wrap(item['d'], w - 24, 6.6)
    base = ty + 22 + 13 * len(tools)
    for i, line in enumerate(desc):
        out.append(f'<text x="{x + 12:.1f}" y="{base + 16 * i}" {SANS} font-size="12.5" fill="{INK}">{escape(line)}</text>')
    return out, base + 16 * (len(desc) - 1)


def check(cx, cy, r=10):
    return (f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r}" fill="{OK}"/>'
            f'<path d="M{cx - .45 * r:.1f} {cy:.1f}l{.3 * r:.1f} {.3 * r:.1f} {.6 * r:.1f}-{.65 * r:.1f}" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>')


if __name__ == '__main__':
    main()
