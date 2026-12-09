# -*- coding: utf-8 -*-
"""生成复选框使用的透明底白色对勾 checkmark.png。"""
import os
from PIL import Image, ImageDraw

SIZE = 36
WHITE = (255, 255, 255, 255)


def build():
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    points = [(10, 19), (16, 25), (27, 12)]
    d.line(points, fill=WHITE, width=5, joint="curve")
    # 端点补圆，避免线帽在小尺寸下出现尖角。
    for x, y in points:
        d.ellipse([x - 3, y - 3, x + 3, y + 3], fill=WHITE)
    return img


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    check = build()
    check.save(os.path.join(here, "checkmark.png"), format="PNG")
    print("勾选图标已生成:", os.path.join(here, "checkmark.png"))
