"""Render Stormwarden's existing shield as PNG assets (requires Pillow)."""

from pathlib import Path

from PIL import Image, ImageDraw


def curve(start, a, b, end):
    return [
        tuple((1-t)**3*start[i] + 3*(1-t)**2*t*a[i] + 3*(1-t)*t*t*b[i] + t**3*end[i] for i in (0, 1))
        for t in (step / 32 for step in range(1, 33))
    ]


def shield(top, right, shoulder, bottom, left, controls):
    points = [top, right, shoulder]
    points += curve(shoulder, *controls[0], bottom)
    points += curve(bottom, *controls[1], left)
    return points


outer = shield((128, 12), (224, 48), (224, 116), (128, 244), (32, 116), [((224, 178), (184, 221)), ((72, 221), (32, 178))]) + [(32, 48)]
rim = shield((128, 20), (216, 53), (216, 116), (128, 235), (40, 116), [((216, 173), (180, 213)), ((76, 213), (40, 173))]) + [(40, 53)]
inner = shield((128, 30), (207, 60), (207, 116), (128, 224), (49, 116), [((207, 165), (178, 201)), ((78, 201), (49, 165))]) + [(49, 60)]
bolt = [(151, 48), (83, 147), (126, 147), (103, 212), (173, 115), (131, 115)]
root = Path(__file__).resolve().parents[1] / "internal/app/web/static"
for name, size, scale in [("icon-192.png", 192, 1), ("icon-512.png", 512, 1), ("icon-maskable-512.png", 512, .7), ("apple-touch-icon.png", 180, .85)]:
    image = Image.new("RGB", (size * 4, size * 4), "#081210")
    drawing = ImageDraw.Draw(image)
    for polygon, fill in [(outer, "#10201c"), (rim, "#6ee7b7"), (inner, "#10201c"), (bolt, "#f5c451")]:
        drawing.polygon([((x - 128) * scale * size / 64 + size * 2, (y - 128) * scale * size / 64 + size * 2) for x, y in polygon], fill=fill)
    image.resize((size, size), Image.Resampling.LANCZOS).save(root / name)
