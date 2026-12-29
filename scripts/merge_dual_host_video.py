# -*- coding: utf-8 -*-
"""
将控制端异机录屏（演示视频/软件安全大作业_异机控制端实录.mp4）与
被控端物理靶机录屏（靶机视频.mp4）按精确时间轴对齐，合成为左右双机同框对比演示视频。
"""

import sys
from pathlib import Path

import imageio.v2 as imageio
import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
CTRL_MP4 = ROOT / "演示视频" / "软件安全大作业_异机控制端实录.mp4"
TARGET_MP4 = ROOT / "靶机视频.mp4"
OUT_MP4 = ROOT / "演示视频" / "软件安全大作业_双机同框跨机演示.mp4"

# 画布尺寸（宽高均为 16 的倍数）
CANVAS_W = 1920
CANVAS_H = 784
TOP_BAR_H = 52
SUB_BAR_H = 40
BODY_Y = TOP_BAR_H + SUB_BAR_H  # 92
BODY_H = CANVAS_H - BODY_Y      # 692
DIV_W = 4
HALF_W = (CANVAS_W - DIV_W) // 2  # 958

# 精确对齐参数（由首尾 3 处关键事件核验：授权放行、Guard 拒绝、BitBlt 截屏）
# target_time = TARGET_OFFSET + TIME_SCALE * ctrl_time
TARGET_OFFSET = 9.5
TIME_SCALE = 1.045
OUT_FPS = 15.0


def load_font(size: int):
    for p in [r"C:\Windows\Fonts\msyhbd.ttc", r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\simhei.ttf"]:
        if Path(p).exists():
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    return ImageFont.load_default()


def fit_in_box(img: Image.Image, box_w: int, box_h: int) -> tuple[Image.Image, int, int]:
    sw, sh = img.size
    scale = min(box_w / sw, box_h / sh)
    nw = max(1, int(round(sw * scale)))
    nh = max(1, int(round(sh * scale)))
    resized = img.resize((nw, nh), Image.Resampling.BILINEAR)
    ox = (box_w - nw) // 2
    oy = (box_h - nh) // 2
    return resized, ox, oy


def build_base_canvas() -> Image.Image:
    base = Image.new("RGB", (CANVAS_W, CANVAS_H), (15, 23, 42))
    draw = ImageDraw.Draw(base)

    # 顶部主标题栏
    draw.rectangle([(0, 0), (CANVAS_W, TOP_BAR_H)], fill=(15, 23, 42))
    f_title = load_font(25)
    title = "《软件安全》课程大作业 · 双物理机真实跨机远程管理与防护拦截同框演示（11组-盛采枫）"
    bbox = draw.textbbox((0, 0), title, font=f_title)
    tw = bbox[2] - bbox[0]
    draw.text(((CANVAS_W - tw) // 2, 10), title, font=f_title, fill=(248, 250, 252))

    # 左右子标题栏
    f_sub = load_font(20)
    draw.rectangle([(0, TOP_BAR_H), (HALF_W, BODY_Y)], fill=(29, 78, 216))
    draw.rectangle([(HALF_W + DIV_W, TOP_BAR_H), (CANVAS_W, BODY_Y)], fill=(15, 118, 110))
    draw.rectangle([(HALF_W, TOP_BAR_H), (HALF_W + DIV_W, CANVAS_H)], fill=(51, 65, 85))

    left_lbl = "【控制端 Controller】宿主机 192.168.137.1（正向发起远程管理与屏幕监控）"
    right_lbl = "【被控端 Agent + Guard】独立物理机 DUCKLINGER · 192.168.137.131:9527"
    lb = draw.textbbox((0, 0), left_lbl, font=f_sub)
    rb = draw.textbbox((0, 0), right_lbl, font=f_sub)
    draw.text(((HALF_W - (lb[2] - lb[0])) // 2, TOP_BAR_H + 7), left_lbl, font=f_sub, fill=(255, 255, 255))
    draw.text((HALF_W + DIV_W + (HALF_W - (rb[2] - rb[0])) // 2, TOP_BAR_H + 7), right_lbl, font=f_sub, fill=(255, 255, 255))

    # 视频区底色
    draw.rectangle([(0, BODY_Y), (HALF_W, CANVAS_H)], fill=(17, 24, 39))
    draw.rectangle([(HALF_W + DIV_W, BODY_Y), (CANVAS_W, CANVAS_H)], fill=(17, 24, 39))
    return base


def main() -> int:
    if not CTRL_MP4.exists():
        print(f"[ERROR] 缺少控制端视频: {CTRL_MP4}", file=sys.stderr)
        return 1
    if not TARGET_MP4.exists():
        print(f"[ERROR] 缺少被控端视频: {TARGET_MP4}", file=sys.stderr)
        return 1

    ctrl_reader = imageio.get_reader(str(CTRL_MP4))
    tgt_reader = imageio.get_reader(str(TARGET_MP4))

    ctrl_meta = ctrl_reader.get_meta_data()
    tgt_meta = tgt_reader.get_meta_data()
    ctrl_fps = float(ctrl_meta.get("fps", 12.0))
    tgt_fps = float(tgt_meta.get("fps", 30.0))
    ctrl_dur = float(ctrl_meta.get("duration", 57.25))

    # 读取控制端全部帧（687 帧，内存可控，便于随机采样）
    ctrl_frames = [frame for frame in ctrl_reader]
    ctrl_reader.close()
    n_ctrl = len(ctrl_frames)
    real_ctrl_dur = n_ctrl / ctrl_fps
    print(f"[INFO] 控制端帧数={n_ctrl}, fps={ctrl_fps}, dur={real_ctrl_dur:.2f}s", flush=True)

    # 顺序读取被控端帧，按需推进索引避免整段 2500+ 帧常驻内存
    total_out_frames = int(round(real_ctrl_dur * OUT_FPS))
    base_canvas = build_base_canvas()

    tgt_iter = iter(tgt_reader)
    cur_tgt_idx = -1
    cur_tgt_frame = None

    def get_target_frame(want_idx: int):
        nonlocal cur_tgt_idx, cur_tgt_frame
        if want_idx < 0:
            want_idx = 0
        while cur_tgt_idx < want_idx:
            try:
                cur_tgt_frame = next(tgt_iter)
                cur_tgt_idx += 1
            except StopIteration:
                break
        return cur_tgt_frame

    OUT_MP4.parent.mkdir(parents=True, exist_ok=True)
    writer = imageio.get_writer(
        str(OUT_MP4),
        fps=OUT_FPS,
        codec="libx264",
        quality=7,
        macro_block_size=16,
    )

    try:
        for i in range(total_out_frames):
            t_ctrl = i / OUT_FPS
            c_idx = min(n_ctrl - 1, int(round(t_ctrl * ctrl_fps)))
            t_tgt = TARGET_OFFSET + TIME_SCALE * t_ctrl
            t_idx = int(round(t_tgt * tgt_fps))

            c_img = Image.fromarray(ctrl_frames[c_idx])
            t_arr = get_target_frame(t_idx)
            if t_arr is None:
                break
            t_img = Image.fromarray(t_arr)

            frame = base_canvas.copy()
            c_fit, cox, coy = fit_in_box(c_img, HALF_W, BODY_H)
            t_fit, tox, toy = fit_in_box(t_img, HALF_W, BODY_H)
            frame.paste(c_fit, (cox, BODY_Y + coy))
            frame.paste(t_fit, (HALF_W + DIV_W + tox, BODY_Y + toy))

            writer.append_data(np.asarray(frame))
            if (i + 1) % 150 == 0 or i + 1 == total_out_frames:
                print(f"[MERGE] {i + 1}/{total_out_frames} frames", flush=True)
    finally:
        writer.close()
        tgt_reader.close()

    print(f"[DUAL VIDEO OK] {OUT_MP4} ({OUT_MP4.stat().st_size} bytes)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
