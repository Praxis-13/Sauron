"""BeauCold welcome video: soft warm washes on warm charcoal, text that sharpens in.

Writes raw RGB frames to stdout, for ffmpeg.
    python3 render.py | ffmpeg -f rawvideo -pix_fmt rgb24 -s 1280x832 -r 30 -i - out.webm
"""
import math
import sys

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H, FPS, SECONDS = 1280, 832, 30, 10
FRAMES = FPS * SECONDS
# The colour field is computed small and smoothly scaled up.
SW, SH = 320, 208

SERIF = "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

# Warm charcoal, like Claude's dark mode.
BASE = np.array([0x22, 0x21, 0x1f], dtype=np.float32) / 255
# (colour, orbit centre x, y, orbit size x, y, speed, phase, radius, strength)
CLOUDS = [
    ((0xa8, 0x55, 0x3c), 0.28, 0.36, 0.20, 0.14, 0.55, 0.0, 0.44, 0.60),  # clay
    ((0x9c, 0x6a, 0x48), 0.72, 0.28, 0.18, 0.15, 0.42, 1.7, 0.40, 0.55),  # peach
    ((0x6e, 0x60, 0x48), 0.60, 0.74, 0.20, 0.12, 0.48, 3.1, 0.46, 0.60),  # sand
    ((0x8a, 0x4e, 0x4c), 0.18, 0.80, 0.16, 0.10, 0.36, 4.4, 0.34, 0.50),  # rose
    ((0x4f, 0x5e, 0x4c), 0.90, 0.66, 0.10, 0.16, 0.60, 2.4, 0.28, 0.45),  # sage
]

ys, xs = np.mgrid[0:SH, 0:SW].astype(np.float32)
xs /= SW
ys /= SH
aspect = SW / SH


def field(t):
    """The clouds at time t (seconds), as a small float RGB image."""
    img = np.broadcast_to(BASE, (SH, SW, 3)).copy()
    for colour, cx, cy, ax, ay, speed, phase, radius, strength in CLOUDS:
        a = t * speed * 0.5 + phase
        x = cx + ax * math.sin(a) + 0.03 * math.sin(a * 2.3)
        y = cy + ay * math.cos(a * 0.8)
        r = radius * (1 + 0.08 * math.sin(a * 1.7))
        d2 = ((xs - x) * aspect) ** 2 + (ys - y) ** 2
        glow = np.exp(-d2 / (2 * (r * 0.5) ** 2))[..., None]
        # On paper, colour is laid on like a wash, not added like light.
        img += (np.array(colour, dtype=np.float32)[None, None, :] / 255 - img) * glow * strength
    # Fade in from the base at the start.
    fade = min(1.0, t / 1.4)
    img = BASE + (img - BASE) * (fade * fade * (3 - 2 * fade))
    return img


def ease(x):
    x = max(0.0, min(1.0, x))
    return 1 - (1 - x) ** 3


def text_layer(t, fonts):
    """The words, each fading and sharpening in at its own time."""
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    lines = [
        # (text, font, y, start, per word, colour)
        ("WELCOME TO", fonts["small"], 300, 1.6, 0.18, (190, 172, 150)),
        ("BeauCold, renewed.", fonts["big"], 350, 2.2, 0.32, (245, 240, 230)),
        ("A calmer home for your post on the cluster.", fonts["sub"], 470, 4.0, 0.12, (200, 190, 176)),
    ]
    for text, font, y, start, step, colour in lines:
        words = text.split(" ")
        space = font.getlength(" ")
        widths = [font.getlength(w) for w in words]
        total = sum(widths) + space * (len(words) - 1)
        x = (W - total) / 2
        for i, (word, width) in enumerate(zip(words, widths)):
            p = ease((t - start - i * step) / 0.9)
            if p > 0:
                word_img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
                ImageDraw.Draw(word_img).text(
                    (x, y + (1 - p) * 14), word, font=font, fill=colour + (int(255 * p),)
                )
                blur = (1 - p) * 10
                if blur > 0.3:
                    word_img = word_img.filter(ImageFilter.GaussianBlur(blur))
                layer = Image.alpha_composite(layer, word_img)
            x += width + space
    return layer


def main():
    fonts = {
        "small": ImageFont.truetype(SANS, 20),
        "big": ImageFont.truetype(SERIF, 92),
        "sub": ImageFont.truetype(SANS, 24),
    }
    rng = np.random.default_rng(7)
    out = sys.stdout.buffer
    for frame in range(FRAMES):
        t = frame / FPS
        small = (np.clip(field(t), 0, 1) * 255).astype(np.uint8)
        bg = Image.fromarray(small, "RGB").resize((W, H), Image.BICUBIC)
        # Fine moving film grain.
        grain = rng.normal(0, 2.5, (H, W, 1)).astype(np.float32)
        arr = np.clip(np.asarray(bg, dtype=np.float32) + grain, 0, 255).astype(np.uint8)
        img = Image.fromarray(arr, "RGB").convert("RGBA")
        img = Image.alpha_composite(img, text_layer(t, fonts)).convert("RGB")
        out.write(img.tobytes())


if __name__ == "__main__":
    main()
