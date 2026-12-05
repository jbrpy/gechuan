# -*- coding: utf-8 -*-
"""生成应用图标 app.ico（多尺寸）。主题：蓝色圆角底 + 白色双向转发箭头。"""
import os
from PIL import Image, ImageDraw

S = 256
RADIUS = 56
TOP = (37, 99, 235)    # #2563eb
BOTTOM = (29, 78, 216) # #1d4ed8
WHITE = (255, 255, 255, 255)


def build():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        t = y / (S - 1)
        c = tuple(int(TOP[i] + (BOTTOM[i] - TOP[i]) * t) for i in range(3))
        gd.line([(0, y), (S, y)], fill=c + (255,))

    mask = Image.new("L", (S, S), 0)
    md = ImageDraw.Draw(mask)
    md.rounded_rectangle([0, 0, S - 1, S - 1], radius=RADIUS, fill=255)
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)

    # 两侧节点圆点（本地 / 公网）
    d.ellipse([34, 116, 66, 148], fill=(255, 255, 255, 210))
    d.ellipse([190, 116, 222, 148], fill=(255, 255, 255, 210))

    # 上排：向右箭头
    d.rounded_rectangle([64, 92, 150, 116], radius=10, fill=WHITE)
    d.polygon([(146, 76), (200, 104), (146, 132)], fill=WHITE)

    # 下排：向左箭头
    d.rounded_rectangle([106, 140, 192, 164], radius=10, fill=WHITE)
    d.polygon([(110, 124), (56, 152), (110, 180)], fill=WHITE)

    return img


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    icon = build()
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48),
             (64, 64), (128, 128), (256, 256)]
    icon.save(os.path.join(here, "app.ico"), format="ICO", sizes=sizes)
    icon.save(os.path.join(here, "app_preview.png"), format="PNG")
    print("图标已生成:", os.path.join(here, "app.ico"))
