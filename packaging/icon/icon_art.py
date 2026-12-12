"""Safety Checker icon, drawn as vectors with cairo (sharp at every size)."""

from __future__ import annotations

import math

import cairocffi as cairo


def hex_rgb(h: str, a: float = 1.0):
    h = h.lstrip("#")
    return (int(h[0:2], 16) / 255, int(h[2:4], 16) / 255, int(h[4:6], 16) / 255, a)


def squircle(ctx, x, y, w, h, r):
    """Rounded square like macOS / iOS app icons."""
    ctx.new_path()
    ctx.move_to(x + r, y)
    ctx.line_to(x + w - r, y)
    ctx.curve_to(x + w - r * 0.45, y, x + w, y + r * 0.45, x + w, y + r)
    ctx.line_to(x + w, y + h - r)
    ctx.curve_to(x + w, y + h - r * 0.45, x + w - r * 0.45, y + h, x + w - r, y + h)
    ctx.line_to(x + r, y + h)
    ctx.curve_to(x + r * 0.45, y + h, x, y + h - r * 0.45, x, y + h - r)
    ctx.line_to(x, y + r)
    ctx.curve_to(x, y + r * 0.45, x + r * 0.45, y, x + r, y)
    ctx.close_path()


def shield(ctx, cx, cy, s):
    """Shield outline centred on (cx, cy), size s (height)."""
    def p(u, v):
        return cx + (u - 0.5) * s, cy + (v - 0.5) * s
    ctx.new_path()
    ctx.move_to(*p(0.5, 0.05))
    ctx.curve_to(*p(0.63, 0.14), *p(0.76, 0.17), *p(0.89, 0.17))
    ctx.line_to(*p(0.89, 0.47))
    ctx.curve_to(*p(0.89, 0.72), *p(0.71, 0.87), *p(0.5, 0.96))
    ctx.curve_to(*p(0.29, 0.87), *p(0.11, 0.72), *p(0.11, 0.47))
    ctx.line_to(*p(0.11, 0.17))
    ctx.curve_to(*p(0.24, 0.17), *p(0.37, 0.14), *p(0.5, 0.05))
    ctx.close_path()


def check(ctx, cx, cy, s, width, rgba, outline=None):
    def p(u, v):
        return cx + (u - 0.5) * s, cy + (v - 0.5) * s
    for colour, w in ([(outline, width * 1.55)] if outline else []) + [(rgba, width)]:
        ctx.new_path()
        ctx.move_to(*p(0.30, 0.53))
        ctx.line_to(*p(0.44, 0.67))
        ctx.line_to(*p(0.71, 0.37))
        ctx.set_line_cap(cairo.LINE_CAP_ROUND)
        ctx.set_line_join(cairo.LINE_JOIN_ROUND)
        ctx.set_line_width(w)
        ctx.set_source_rgba(*colour)
        ctx.stroke()


def background(ctx, S, top, bottom):
    m = S * 0.06                       # small margin, like real app icons
    squircle(ctx, m, m, S - 2 * m, S - 2 * m, S * 0.2)
    g = cairo.LinearGradient(0, m, 0, S - m)
    g.add_color_stop_rgba(0, *hex_rgb(top))
    g.add_color_stop_rgba(1, *hex_rgb(bottom))
    ctx.set_source(g)
    ctx.fill_preserve()
    ctx.set_source_rgba(0, 0, 0, 0.10)
    ctx.set_line_width(max(1, S * 0.004))
    ctx.stroke()
    return m


# --------------------------------------------------------------------------- concepts

def concept_a(ctx, S):
    """Green shield: a green shield with a white tick, on the app's dark slate."""
    background(ctx, S, "#37474F", "#1C262B")
    cx, cy, s = S / 2, S * 0.52, S * 0.70
    shield(ctx, cx, cy + S * 0.012, s)            # soft shadow
    ctx.set_source_rgba(0, 0, 0, 0.30)
    ctx.fill()
    shield(ctx, cx, cy, s)
    g = cairo.LinearGradient(0, cy - s / 2, 0, cy + s / 2)
    g.add_color_stop_rgba(0, *hex_rgb("#5CC461"))
    g.add_color_stop_rgba(1, *hex_rgb("#2E7D32"))
    ctx.set_source(g)
    ctx.fill()
    ctx.save()                                     # glossy left half
    shield(ctx, cx, cy, s)
    ctx.clip()
    ctx.rectangle(0, 0, cx, S)
    ctx.set_source_rgba(1, 1, 1, 0.10)
    ctx.fill()
    ctx.restore()
    check(ctx, cx, cy, s, S * 0.075, (1, 1, 1, 1))


def concept_b(ctx, S):
    """Magnifier: a document examined by a magnifying glass showing a green tick."""
    background(ctx, S, "#E8F1FB", "#C5DCF5")
    # document
    dx, dy, dw, dh, fold = S * 0.22, S * 0.17, S * 0.44, S * 0.58, S * 0.11
    ctx.new_path()
    ctx.move_to(dx, dy)
    ctx.line_to(dx + dw - fold, dy)
    ctx.line_to(dx + dw, dy + fold)
    ctx.line_to(dx + dw, dy + dh)
    ctx.line_to(dx, dy + dh)
    ctx.close_path()
    ctx.set_source_rgba(1, 1, 1, 1)
    ctx.fill_preserve()
    ctx.set_source_rgba(*hex_rgb("#90A4AE"))
    ctx.set_line_width(S * 0.012)
    ctx.set_line_join(cairo.LINE_JOIN_ROUND)
    ctx.stroke()
    ctx.new_path()
    ctx.move_to(dx + dw - fold, dy)
    ctx.line_to(dx + dw - fold, dy + fold)
    ctx.line_to(dx + dw, dy + fold)
    ctx.stroke()
    ctx.set_source_rgba(*hex_rgb("#B0BEC5"))
    for i in range(4):                             # text lines
        y = dy + fold + S * 0.06 + i * S * 0.065
        ctx.rectangle(dx + S * 0.06, y, dw * (0.62 if i % 2 else 0.72), S * 0.022)
    ctx.fill()
    # magnifying glass
    lx, ly, lr = S * 0.60, S * 0.58, S * 0.17
    ctx.set_line_cap(cairo.LINE_CAP_ROUND)
    ctx.new_path()
    a = math.radians(45)
    ctx.move_to(lx + lr * math.cos(a) * 0.95, ly + lr * math.sin(a) * 0.95)
    ctx.line_to(lx + lr * 1.85 * math.cos(a), ly + lr * 1.85 * math.sin(a))
    ctx.set_source_rgba(*hex_rgb("#263238"))
    ctx.set_line_width(S * 0.07)
    ctx.stroke()
    ctx.arc(lx, ly, lr, 0, 2 * math.pi)
    ctx.set_source_rgba(*hex_rgb("#E8F5E9"))
    ctx.fill_preserve()
    ctx.set_source_rgba(*hex_rgb("#263238"))
    ctx.set_line_width(S * 0.045)
    ctx.stroke()
    check(ctx, lx, ly, lr * 1.9, S * 0.05, hex_rgb("#2E7D32"))


def concept_c(ctx, S):
    """Four colours: a shield in the app's 4 verdict colours, with a white tick."""
    background(ctx, S, "#FFFFFF", "#E6EAED")
    cx, cy, s = S / 2, S * 0.52, S * 0.72
    shield(ctx, cx, cy + S * 0.012, s)
    ctx.set_source_rgba(0, 0, 0, 0.18)
    ctx.fill()
    ctx.save()
    shield(ctx, cx, cy, s)
    ctx.clip()
    top = cy - s / 2
    colours = ["#C62828", "#F57C00", "#F2C94C", "#2E7D32"]
    bands = [0.0, 0.24, 0.42, 0.58, 1.0]           # green gets the most room
    for i, col in enumerate(colours):
        ctx.rectangle(0, top + bands[i] * s, S, (bands[i + 1] - bands[i]) * s + 1)
        ctx.set_source_rgba(*hex_rgb(col))
        ctx.fill()
    ctx.restore()
    shield(ctx, cx, cy, s)
    ctx.set_source_rgba(*hex_rgb("#263238"))
    ctx.set_line_width(S * 0.022)
    ctx.stroke()
    check(ctx, cx, cy + s * 0.04, s, S * 0.072, (1, 1, 1, 1), outline=hex_rgb("#263238"))


CONCEPTS = {"A": ("Green shield", concept_a), "B": ("Magnifier on document", concept_b),
            "C": ("4-colour shield", concept_c)}


def render(fn, size: int) -> cairo.ImageSurface:
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, size, size)
    ctx = cairo.Context(surf)
    ctx.set_antialias(cairo.ANTIALIAS_BEST)
    fn(ctx, size)
    return surf
