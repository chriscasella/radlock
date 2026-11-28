"""Generates Radlock's icons. Re-run after editing: `python assets/make_icons.py`

Outputs (next to this script):
  radlock-file.ico   icon for .radlock files (document + lock badge)
  app.ico        program icon, embedded into the .exe by build.rs
  app-128.rgba   raw 128x128 RGBA for the window title bar / taskbar
  icon.png, radlock-file-128.png   PNGs for the README
  preview.png    contact sheet of every size on light and dark backgrounds

Each size is drawn separately at 4x and downsampled, and small sizes drop detail,
so 16 px stays crisp instead of being a blurry shrink of the 256 px art.
"""

from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter, ImageChops

HERE = Path(__file__).resolve().parent
SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
SS = 4  # supersampling factor

CYAN = (34, 211, 238)
VIOLET = (139, 92, 246)
INK = (11, 16, 38)
PAGE = (248, 250, 252)
PAGE_EDGE = (100, 116, 139)
FOLD = (203, 213, 225)
TILE_A = (12, 18, 46)
TILE_B = (59, 31, 120)


def gradient(w, h, top, bottom, diagonal=False):
    """Vertical (or top-left -> bottom-right) linear gradient."""
    g = Image.new("RGBA", (w, h))
    px = g.load()
    for y in range(h):
        for x in range(w):
            t = ((x + y) / (w + h - 2)) if diagonal else (y / max(h - 1, 1))
            px[x, y] = tuple(round(a + (b - a) * t) for a, b in zip(top, bottom)) + (255,)
    return g


def lock_mask(n, box, detail):
    """Padlock silhouette (body + shackle) inside box=(x0,y0,x1,y1), canvas n x n.
    Returns (lock_mask, keyhole_mask)."""
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    P = lambda fx, fy: (x0 + fx * w, y0 + fy * h)

    m = Image.new("L", (n, n), 0)
    d = ImageDraw.Draw(m)
    # Body
    bx0, by0 = P(0.10, 0.44)
    bx1, by1 = P(0.90, 0.98)
    d.rounded_rectangle([bx0, by0, bx1, by1], radius=0.13 * w, fill=255)
    # Shackle: thick U. Thicker at small sizes so it survives downsampling.
    t = (0.15 if detail < 2 else 0.12) * w
    sx0, sy0 = P(0.24, 0.04)
    sx1, _ = P(0.76, 0.04)
    _, leg_bottom = P(0, 0.50)
    arc_box = [sx0, sy0, sx1, sy0 + (sx1 - sx0)]
    d.arc(arc_box, 180, 360, fill=255, width=round(t))
    mid_y = sy0 + (sx1 - sx0) / 2
    d.rectangle([sx0, mid_y, sx0 + t, leg_bottom], fill=255)
    d.rectangle([sx1 - t, mid_y, sx1, leg_bottom], fill=255)

    k = Image.new("L", (n, n), 0)
    kd = ImageDraw.Draw(k)
    cx, cy = P(0.5, 0.66)
    r = (0.10 if detail < 2 else 0.085) * w
    kd.ellipse([cx - r, cy - r, cx + r, cy + r], fill=255)
    if detail >= 1:
        sw = r * 0.55
        _, kb = P(0, 0.86)
        kd.polygon([(cx - sw * 0.6, cy), (cx + sw * 0.6, cy), (cx + sw, kb), (cx - sw, kb)], fill=255)
    return m, k


def paint_lock(img, box, detail, glow=True):
    n = img.size[0]
    m, k = lock_mask(n, box, detail)
    x0, y0, x1, y1 = [round(v) for v in box]
    if glow and detail >= 1:
        g = m.filter(ImageFilter.GaussianBlur(n * 0.035))
        glow_layer = Image.new("RGBA", (n, n), CYAN + (0,))
        glow_layer.putalpha(g.point(lambda a: int(a * 0.75)))
        img.alpha_composite(glow_layer)
    grad = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    grad.paste(gradient(x1 - x0, y1 - y0, CYAN, VIOLET), (x0, y0))
    body_alpha = ImageChops.subtract(m, k)
    grad.putalpha(ImageChops.multiply(grad.getchannel("A"), body_alpha))
    img.alpha_composite(grad)
    # Solid dark keyhole (otherwise the glow behind shows through it).
    hole = Image.new("RGBA", (n, n), INK + (0,))
    hole.putalpha(ImageChops.multiply(k, m))
    img.alpha_composite(hole)
    # Subtle top highlight on the body for depth.
    if detail >= 2:
        hl = Image.new("L", (n, n), 0)
        hd = ImageDraw.Draw(hl)
        w, h = x1 - x0, y1 - y0
        hd.rounded_rectangle(
            [x0 + 0.16 * w, y0 + 0.48 * h, x0 + 0.84 * w, y0 + 0.56 * h],
            radius=0.04 * w, fill=70,
        )
        hl = ImageChops.multiply(hl, body_alpha)
        white = Image.new("RGBA", (n, n), (255, 255, 255, 0))
        white.putalpha(hl)
        img.alpha_composite(white)


def detail_for(size):
    return 0 if size <= 20 else 1 if size <= 40 else 2


def draw_file_icon(size):
    n = size * SS
    detail = detail_for(size)
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # Page with folded top-right corner.
    px0, py0, px1, py1 = 0.14 * n, 0.03 * n, 0.80 * n, 0.97 * n
    f = 0.20 * n
    outline = max(SS, round(n / 64))
    page = [(px0, py0), (px1 - f, py0), (px1, py0 + f), (px1, py1), (px0, py1)]
    d.polygon(page, fill=PAGE_EDGE)
    inset = outline
    inner = [(px0 + inset, py0 + inset), (px1 - f - inset * 0.4, py0 + inset),
             (px1 - inset, py0 + f + inset * 0.4), (px1 - inset, py1 - inset),
             (px0 + inset, py1 - inset)]
    d.polygon(inner, fill=PAGE)
    d.polygon([(px1 - f, py0), (px1 - f, py0 + f), (px1, py0 + f)], fill=FOLD)
    d.line([(px1 - f, py0), (px1 - f, py0 + f), (px1, py0 + f)], fill=PAGE_EDGE, width=outline)

    # "Scrambled text": segmented bars, fading from violet to slate.
    if detail >= 1:
        rows = [
            [0.10, 0.06, 0.16],
            [0.18, 0.08, 0.10, 0.06],
            [0.08, 0.14, 0.12],
            [0.12, 0.06],
        ]
        bar_h = 0.045 * n
        gap = 0.025 * n
        y = 0.20 * n if detail >= 2 else 0.24 * n
        for i, row in enumerate(rows if detail >= 2 else rows[:2]):
            x = px0 + 0.09 * n
            col = tuple(round(a + (b - a) * i / 3) for a, b in zip(VIOLET, (148, 163, 184)))
            for wfrac in row:
                w = wfrac * n
                if x + w > px1 - 0.1 * n:
                    break
                d.rounded_rectangle([x, y, x + w, y + bar_h], radius=bar_h / 2, fill=col)
                x += w + gap
            y += bar_h + 0.05 * n

    # Lock badge over the bottom-right, with a dark ring so it pops off the page.
    lb = (0.40 * n, 0.40 * n, 0.99 * n, 0.99 * n) if detail >= 1 else (0.30 * n, 0.30 * n, 1.0 * n, 1.0 * n)
    m, _ = lock_mask(n, lb, detail)
    ring = m.filter(ImageFilter.MaxFilter(2 * max(1, round(n * (0.02 if detail else 0.035))) + 1))
    ring_layer = Image.new("RGBA", (n, n), INK + (0,))
    ring_layer.putalpha(ring)
    img.alpha_composite(ring_layer)
    paint_lock(img, lb, detail, glow=False)

    return img.resize((size, size), Image.LANCZOS)


def draw_app_icon(size):
    n = size * SS
    detail = detail_for(size)
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))

    # Rounded tile with diagonal gradient.
    tile_mask = Image.new("L", (n, n), 0)
    pad = 0.04 * n if detail else 0.0
    ImageDraw.Draw(tile_mask).rounded_rectangle([pad, pad, n - pad, n - pad], radius=0.22 * n, fill=255)
    tile = gradient(n, n, TILE_A, TILE_B, diagonal=True)
    tile.putalpha(tile_mask)
    img.alpha_composite(tile)

    # Faint grid of "cipher" dots, brighter toward the top-left.
    if detail >= 2:
        dots = Image.new("RGBA", (n, n), (0, 0, 0, 0))
        dd = ImageDraw.Draw(dots)
        step = n / 11
        r = n * 0.008
        for iy in range(1, 11):
            for ix in range(1, 11):
                if (ix * 7 + iy * 3) % 5 == 0:
                    continue  # irregular pattern
                a = max(0, 70 - (ix + iy) * 3)
                cx, cy = ix * step, iy * step
                dd.ellipse([cx - r, cy - r, cx + r, cy + r], fill=CYAN + (a,))
        dots.putalpha(ImageChops.multiply(dots.getchannel("A"), tile_mask))
        img.alpha_composite(dots)

    # Thin inner border for definition on dark taskbars.
    if detail >= 1:
        ImageDraw.Draw(img).rounded_rectangle(
            [pad, pad, n - pad, n - pad], radius=0.22 * n,
            outline=(255, 255, 255, 40), width=max(SS, round(n / 96)),
        )

    lb = (0.20 * n, 0.12 * n, 0.80 * n, 0.88 * n) if detail else (0.14 * n, 0.08 * n, 0.86 * n, 0.94 * n)
    paint_lock(img, lb, detail, glow=True)
    return img.resize((size, size), Image.LANCZOS)


def save_ico(path, draw):
    imgs = [draw(s) for s in SIZES]
    big = imgs[-1]
    big.save(path, format="ICO", sizes=[(s, s) for s in SIZES], append_images=imgs[:-1])
    return imgs


def preview(file_imgs, app_imgs):
    show = [16, 24, 32, 48, 64, 128, 256]
    pick = lambda imgs: [i for i in imgs if i.size[0] in show]
    pad = 16
    width = sum(show) + pad * (len(show) + 1)
    row_h = 256 + pad * 2
    sheet = Image.new("RGBA", (width, row_h * 4), (0, 0, 0, 255))
    for r, (bg, imgs) in enumerate([
        ((243, 244, 246), pick(file_imgs)), ((32, 32, 36), pick(file_imgs)),
        ((243, 244, 246), pick(app_imgs)), ((32, 32, 36), pick(app_imgs)),
    ]):
        band = Image.new("RGBA", (width, row_h), bg + (255,))
        x = pad
        for im in imgs:
            band.alpha_composite(im, (x, pad + 256 - im.size[1]))
            x += im.size[0] + pad
        sheet.alpha_composite(band, (0, r * row_h))
    sheet.convert("RGB").save(HERE / "preview.png")


if __name__ == "__main__":
    f = save_ico(HERE / "radlock-file.ico", draw_file_icon)
    a = save_ico(HERE / "app.ico", draw_app_icon)
    (HERE / "app-128.rgba").write_bytes(draw_app_icon(128).tobytes())
    draw_app_icon(128).save(HERE / "icon.png")          # README header
    draw_file_icon(128).save(HERE / "radlock-file-128.png")
    preview(f, a)
    # Zoomed small sizes (nearest-neighbour) to check pixel legibility.
    small = [i for i in f + a if i.size[0] <= 32]
    z = 6
    zoom = Image.new("RGBA", (sum(i.size[0] * z + 12 for i in small) + 12, 32 * z + 24), (200, 200, 205, 255))
    x = 12
    for i in small:
        zoom.alpha_composite(i.resize((i.size[0] * z,) * 2, Image.NEAREST), (x, 12))
        x += i.size[0] * z + 12
    zoom.convert("RGB").save(HERE / "preview-small.png")
    print("wrote radlock-file.ico, app.ico, app-128.rgba, preview.png")
