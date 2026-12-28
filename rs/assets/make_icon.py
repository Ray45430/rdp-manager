# -*- coding: utf-8 -*-
"""生成 RDP 管理器图标：蓝色圆角底 + 白色显示器 + 双向箭头（远程连接）。
输出: icon.ico (16..256 多尺寸) 与 icon_64.rgba (64x64 RGBA 原始字节，供窗口图标用)"""
import os
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
S = 1024
WHITE = (255, 255, 255, 255)
DARK = (15, 23, 42, 255)  # 屏幕内部深色

img = Image.new("RGBA", (S, S), (0, 0, 0, 0))

# 背景：竖直渐变圆角方块
top = (59, 130, 246)   # #3B82F6
bot = (29, 78, 216)    # #1D4ED8
grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
gd = ImageDraw.Draw(grad)
for y in range(S):
    t = y / (S - 1)
    gd.line([(0, y), (S, y)], fill=(
        int(top[0] + (bot[0] - top[0]) * t),
        int(top[1] + (bot[1] - top[1]) * t),
        int(top[2] + (bot[2] - top[2]) * t),
        255,
    ))
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle([32, 32, S - 32, S - 32], radius=215, fill=255)
img.paste(grad, (0, 0), mask)

d = ImageDraw.Draw(img)

# 显示器：外框（白） + 内屏（深色）
d.rounded_rectangle([180, 180, 844, 640], radius=56, fill=WHITE)
d.rounded_rectangle([226, 226, 798, 594], radius=30, fill=DARK)

# 屏幕内双向箭头：上箭头向右，下箭头向左
lw = 40
# 向右
d.line([(300, 362), (690, 362)], fill=WHITE, width=lw)
d.polygon([(672, 314), (768, 362), (672, 410)], fill=WHITE)
# 向左
d.line([(724, 466), (334, 466)], fill=WHITE, width=lw)
d.polygon([(352, 418), (256, 466), (352, 514)], fill=WHITE)

# 支架与底座
d.rectangle([448, 640, 576, 716], fill=WHITE)
d.rounded_rectangle([316, 716, 708, 772], radius=28, fill=WHITE)

# 导出各尺寸
sizes = [16, 24, 32, 48, 64, 128, 256]
frames = {}
for s in sizes:
    frames[s] = img.resize((s, s), Image.LANCZOS)

# ICO：以 256 为主图，PIL 按 sizes 重采样写入
frames[256].save(os.path.join(HERE, "icon.ico"), format="ICO",
                 sizes=[(s, s) for s in sizes])

# 64x64 RGBA 原始字节（窗口图标）
with open(os.path.join(HERE, "icon_64.rgba"), "wb") as f:
    f.write(frames[64].tobytes())

# 预览图（256）
frames[256].save(os.path.join(HERE, "icon_preview.png"))
print("icon.ico bytes:", os.path.getsize(os.path.join(HERE, "icon.ico")))
print("icon_64.rgba bytes:", os.path.getsize(os.path.join(HERE, "icon_64.rgba")))
