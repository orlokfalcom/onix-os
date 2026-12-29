"""Componentes Visuais Modulares do Onix Desktop (Emblema Onix Prism, Icones & Wallpaper).

Extraido de `onixos/shell/gui.py` para manter modularidade, clareza e
testabilidade isolada de todos os elementos graficos proprietarios do Onix OS.
"""

DESKTOP_ICONS = [
    ("TERM", "Terminal\nOnix", "terminal"),
    ("OFF", "Onix\nOffice", "office"),
    ("ARQ", "Arquivos", "files"),
    ("MON", "Monitor\nSistema", "monitor"),
    ("SEC", "Centro\nSeguranca", "security"),
    ("KALI", "Kali\nSecOps", "kali"),
    ("BRAIN", "Onix IA", "brain"),
    ("PKG", "Pacotes &\nTCC", "packages"),
    ("EDIT", "Bloco de\nNotas", "editor"),
    ("CFG", "Configu-\nracoes", "settings"),
    ("HELP", "Ajuda &\nGuias", "help"),
]


def _hex_to_rgb(h: str) -> tuple:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _lerp_color(c1: str, c2: str, t: float) -> str:
    r1, g1, b1 = _hex_to_rgb(c1)
    r2, g2, b2 = _hex_to_rgb(c2)
    r = int(r1 + (r2 - r1) * t)
    g = int(g1 + (g2 - g1) * t)
    b = int(b1 + (b2 - b1) * t)
    return "#%02x%02x%02x" % (r, g, b)


def _draw_vector_icon(canvas, tag: str, accent: str, bg_tile: str, text_fg: str, size: int = 44) -> None:
    """Desenha icone vetorial nitido escalavel no Canvas (padrao 44x44 ou 32x32 no Dock)."""
    canvas.delete("all")
    s = size / 44.0

    def sc(*coords):
        return [int(round(c * s)) for c in coords]

    w2 = max(1, int(round(2 * s)))
    canvas.create_rectangle(*sc(3, 3, 41, 41), fill=bg_tile, outline=accent, width=1)
    if tag == "TERM":
        canvas.create_line(*sc(12, 16, 19, 22, 12, 28), fill=accent, width=w2, capstyle="round", joinstyle="round")
        canvas.create_line(*sc(22, 28, 32, 28), fill=text_fg, width=w2, capstyle="round")
    elif tag == "ARQ":
        canvas.create_polygon(*sc(10, 14, 19, 14, 22, 17, 34, 17, 34, 31, 10, 31), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(10, 20, 34, 20), fill=accent, width=1)
    elif tag == "OFF":
        canvas.create_rectangle(*sc(10, 10, 34, 34), outline=accent, width=w2)
        canvas.create_line(*sc(10, 18, 34, 18), fill=accent, width=1)
        canvas.create_line(*sc(19, 18, 19, 34), fill=accent, width=1)
        canvas.create_line(*sc(22, 23, 30, 23), fill=text_fg, width=w2)
        canvas.create_line(*sc(22, 28, 30, 28), fill=text_fg, width=w2)
    elif tag == "MON":
        canvas.create_rectangle(*sc(9, 12, 35, 31), outline=accent, width=1)
        canvas.create_line(*sc(11, 23, 16, 23, 19, 16, 23, 28, 26, 20, 29, 23, 33, 23), fill=accent, width=w2)
    elif tag == "SEC":
        canvas.create_polygon(*sc(22, 9, 33, 13, 32, 24, 22, 34, 12, 24, 11, 13), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(17, 21, 21, 25, 28, 17), fill=text_fg, width=w2, capstyle="round", joinstyle="round")
    elif tag == "KALI":
        canvas.create_oval(*sc(10, 10, 34, 34), outline=accent, width=w2)
        canvas.create_oval(*sc(16, 16, 28, 28), outline=text_fg, width=1)
        canvas.create_line(*sc(22, 7, 22, 37), fill=accent, width=1)
        canvas.create_line(*sc(7, 22, 37, 22), fill=accent, width=1)
    elif tag == "BRAIN":
        canvas.create_polygon(*sc(22, 8, 34, 15, 34, 29, 22, 36, 10, 29, 10, 15), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(15, 18, 22, 22, 29, 18), fill=text_fg, width=w2)
        canvas.create_line(*sc(22, 22, 22, 31), fill=accent, width=w2)
        for nx, ny in ((15, 18), (29, 18), (22, 22), (22, 31)):
            canvas.create_oval(*sc(nx - 2, ny - 2, nx + 2, ny + 2), fill=accent, outline=text_fg)
    elif tag == "PKG":
        canvas.create_polygon(*sc(22, 9, 34, 15, 34, 29, 22, 35, 10, 29, 10, 15), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(10, 15, 22, 21, 34, 15), fill=text_fg, width=w2)
        canvas.create_line(*sc(22, 21, 22, 35), fill=accent, width=w2)
    elif tag == "EDIT":
        canvas.create_rectangle(*sc(12, 10, 32, 34), outline=accent, width=w2)
        canvas.create_line(*sc(16, 17, 28, 17), fill=text_fg, width=w2)
        canvas.create_line(*sc(16, 22, 28, 22), fill=accent, width=w2)
        canvas.create_line(*sc(16, 27, 24, 27), fill=text_fg, width=w2)
    elif tag == "CFG":
        for y_pos, knob_x in ((15, 26), (22, 17), (29, 28)):
            canvas.create_line(*sc(11, y_pos, 33, y_pos), fill=text_fg, width=1)
            canvas.create_oval(*sc(knob_x - 3, y_pos - 3, knob_x + 3, y_pos + 3), fill=accent, outline=accent)
    else:
        canvas.create_oval(*sc(11, 11, 33, 33), outline=accent, width=w2)
        canvas.create_text(*sc(22, 22), text="?", fill=text_fg, font=("Segoe UI", max(9, int(13 * s)), "bold"))


def draw_onix_start_emblem(canvas, color: str, bg_c: str) -> None:
    """Desenha o emblema hexagonal exclusivo Onix Prism no botao Iniciar."""
    canvas.configure(bg=bg_c)
    canvas.delete("all")
    canvas.create_polygon(11, 1, 20, 6, 20, 16, 11, 21, 2, 16, 2, 6, fill="", outline=color, width=2)
    canvas.create_polygon(11, 6, 15, 11, 11, 16, 7, 11, fill=color, outline="")


def draw_onix_prism_wallpaper(canvas, w: int, h: int, palette: dict, show_grid: bool = True) -> None:
    """Renderiza o papel de parede exclusivo Onix Prism Neural no canvas da area de trabalho."""
    p = palette
    canvas.configure(bg=p["desktop"])
    canvas.delete("all")

    bands = 32
    top_c = p.get("desktop_top", p["desktop"])
    bot_c = p.get("desktop_bottom", p["desktop"])
    bh = (h / float(bands)) + 1.0
    for i in range(bands):
        col = _lerp_color(top_c, bot_c, i / float(bands - 1))
        canvas.create_rectangle(0, int(i * bh), w, int((i + 1) * bh) + 1, fill=col, outline="")

    if show_grid:
        step = 48
        dot_c = p["desktop_grid"]
        for gx in range(24, w, step):
            for gy in range(24, h, step):
                canvas.create_rectangle(gx, gy, gx + 1, gy + 1, fill=dot_c, outline="")

    px = int(w * 0.62)
    py = int(h * 0.46)
    ray_col = _lerp_color(p["desktop_top"], p["border_active"], 0.22)
    ray_col2 = _lerp_color(p["desktop_top"], p["cyan"], 0.30)
    canvas.create_polygon(px - 220, py - 140, w, 0, w, int(h * 0.55), px - 60, py + 40, fill=ray_col, outline="")
    canvas.create_polygon(px - 120, py - 60, w, int(h * 0.18), w, h, px - 180, py + 150, fill=ray_col2, outline="")

    hex_fill = _lerp_color(p["desktop"], p["border_active"], 0.45)
    hex_inner = _lerp_color(p["desktop"], p["cyan"], 0.25)
    q_hi = p["cyan"]
    canvas.create_oval(px - 126, py - 126, px + 126, py + 126, outline=_lerp_color(p["desktop"], q_hi, 0.32), width=1)
    canvas.create_polygon(
        px, py - 108,
        px + 94, py - 54,
        px + 94, py + 54,
        px, py + 108,
        px - 94, py + 54,
        px - 94, py - 54,
        fill=hex_fill,
        outline=q_hi,
        width=2,
    )
    canvas.create_polygon(
        px, py - 62,
        px + 54, py - 31,
        px + 54, py + 31,
        px, py + 62,
        px - 54, py + 31,
        px - 54, py - 31,
        fill=hex_inner,
        outline=p["violet"],
        width=1,
    )
    canvas.create_line(px, py - 108, px, py, fill=q_hi, width=1)
    canvas.create_line(px + 94, py + 54, px, py, fill=q_hi, width=1)
    canvas.create_line(px - 94, py + 54, px, py, fill=q_hi, width=1)
    canvas.create_oval(px - 10, py - 10, px + 10, py + 10, fill=q_hi, outline=p["text"], width=1)
    canvas.create_text(px, py + 148, text="ONIX OS  //  AI-NATIVE ZERO-TRUST", fill=p["muted"], font=("Segoe UI", 9, "bold"))
