# -*- coding: utf-8 -*-
"""
将 docs/ 与 reverse_analysis/ 中的 Markdown 交付文档批量转换为排版规范的 .docx 文件，
输出至 docs/deliverables/，并自动将关键 GUI 实拍截图嵌入《测试文档.docx》。
"""

import re
from pathlib import Path

from docx import Document
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "deliverables"


def setup_doc_styles(doc: Document):
    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    normal.font.size = Pt(10.5)


def strip_md_inline(text: str) -> str:
    # 简化常见 Markdown 行内链接和粗体标记，便于 Word 清晰阅读
    text = re.sub(r"\[([^\]]+)\]\([^\)]+\)", r"\1", text)
    text = text.replace("**", "").replace("`", "")
    return text.strip()


def flush_table(doc: Document, rows: list[list[str]]):
    if not rows:
        return
    cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=cols)
    table.style = "Table Grid"
    for r_idx, row in enumerate(rows):
        for c_idx in range(cols):
            val = strip_md_inline(row[c_idx]) if c_idx < len(row) else ""
            cell = table.cell(r_idx, c_idx)
            cell.text = val
            for p in cell.paragraphs:
                for run in p.runs:
                    run.font.name = "Microsoft YaHei"
                    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
                    run.font.size = Pt(9.5)
                    if r_idx == 0:
                        run.bold = True
    doc.add_paragraph()


def md_to_docx(src_md: Path, dst_docx: Path, extra_images: list[tuple[str, Path]] | None = None):
    doc = Document()
    setup_doc_styles(doc)

    lines = src_md.read_text(encoding="utf-8").splitlines()
    in_code = False
    code_lines: list[str] = []
    table_rows: list[list[str]] = []

    def end_table():
        nonlocal table_rows
        if table_rows:
            flush_table(doc, table_rows)
            table_rows = []

    for raw in lines:
        line = raw.rstrip()

        if line.startswith("```"):
            end_table()
            if not in_code:
                in_code = True
                code_lines = []
            else:
                in_code = False
                p = doc.add_paragraph()
                run = p.add_run("\n".join(code_lines))
                run.font.name = "Consolas"
                run.font.size = Pt(8.5)
                run.font.color.rgb = RGBColor(0x22, 0x22, 0x22)
            continue

        if in_code:
            code_lines.append(line)
            continue

        # 表格行识别
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            table_rows.append(cells)
            continue
        else:
            end_table()

        if not line or line == "---":
            continue

        if line.startswith("# "):
            h = doc.add_heading(strip_md_inline(line[2:]), level=0)
            for run in h.runs:
                run.font.name = "Microsoft YaHei"
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        elif line.startswith("## "):
            h = doc.add_heading(strip_md_inline(line[3:]), level=1)
            for run in h.runs:
                run.font.name = "Microsoft YaHei"
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        elif line.startswith("### "):
            h = doc.add_heading(strip_md_inline(line[4:]), level=2)
            for run in h.runs:
                run.font.name = "Microsoft YaHei"
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        elif line.startswith("> "):
            p = doc.add_paragraph(strip_md_inline(line[2:]))
            for run in p.runs:
                run.italic = True
                run.font.color.rgb = RGBColor(0x44, 0x44, 0x44)
        elif line.startswith("- ") or line.startswith("  - "):
            p = doc.add_paragraph(strip_md_inline(line.lstrip("- ").strip()), style="List Bullet")
            for run in p.runs:
                run.font.name = "Microsoft YaHei"
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        elif re.match(r"^\d+\.\s+", line):
            p = doc.add_paragraph(strip_md_inline(line))
            for run in p.runs:
                run.font.name = "Microsoft YaHei"
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        else:
            p = doc.add_paragraph(strip_md_inline(line))
            for run in p.runs:
                run.font.name = "Microsoft YaHei"
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")

    end_table()

    if extra_images:
        h = doc.add_heading("附录：关键实机验收界面截图", level=1)
        for run in h.runs:
            run.font.name = "Microsoft YaHei"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        for caption, img_path in extra_images:
            if img_path.exists():
                doc.add_paragraph(caption)
                doc.add_picture(str(img_path), width=Inches(5.8))

    dst_docx.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(dst_docx))


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    p0_dir = ROOT / "build" / "validation" / "p0-20261201-231800"
    shot_dir = ROOT / "build" / "validation" / "screenshots-20261229"
    test_imgs = [
        ("图 1：Agent 被管理端明示授权提醒弹窗（分区展示内核验证的真实来源 IP/端口与对端自填声明）", shot_dir / "01_agent_consent_popup.png"),
        ("图 2：Agent 被管理端常驻【正被管理】状态主界面（实时显示连接四元组、实验根目录与断开按钮）", shot_dir / "02_agent_managed_state.png"),
        ("图 3：Guard 防护软件敏感操作拦截裁决弹窗（展示 PID/req_id、30 秒倒计时、记住同类操作与允许/拒绝）", shot_dir / "03_guard_decision_popup.png"),
        ("图 4：ControllerGui 管理端【文件管理】视图（浏览目录成功，支持下载/执行与心跳校验）", shot_dir / "04_controller_gui_files.png"),
        ("图 5：ControllerGui 管理端【进程控制】视图（枚举 200+ 系统进程，支持启动与结束进程）", shot_dir / "05_controller_gui_procs.png"),
        ("图 6：Guard 防护软件主界面与实时审计日志（记录 HOOK_INSTALLED 及全部裁决明细）", shot_dir / "06_guard_main_audit.png"),
        ("图 7：Guard 人工拒绝浏览子目录后，GUI 明确标出拒绝对象并保留原目录与更新时间", p0_dir / "gui-denied.jpg"),
        ("图 8：Agent V2 通过 DXGI Desktop Duplication 远程抓屏实拍效果（2560x1440 清晰桌面画面）", shot_dir / "08_remote_screen_v2_dxgi.jpg"),
    ]

    targets = [
        (ROOT / "docs" / "提交的文件清单.md", OUT_DIR / "提交的文件清单.docx", None),
        (ROOT / "docs" / "概要设计文档.md", OUT_DIR / "概要设计文档.docx", None),
        (ROOT / "docs" / "测试文档.md", OUT_DIR / "测试文档.docx", test_imgs),
        (ROOT / "reverse_analysis" / "拓展1_逆向与指令级对比分析报告.md", OUT_DIR / "拓展1_逆向与指令级对比分析报告.docx", None),
        (ROOT / "docs" / "拓展2_防护绕过与二次拦截分析报告.md", OUT_DIR / "拓展2_防护绕过与二次拦截分析报告.docx", None),
        (ROOT / "docs" / "附件3_小组完成情况评价表.md", OUT_DIR / "附件3_小组完成情况评价表.docx", None),
        (ROOT / "docs" / "附件4_软件安全大作业AI使用说明表.md", OUT_DIR / "附件4_软件安全大作业AI使用说明表.docx", None),
        (ROOT / "docs" / "各阶段问题与解决方案复盘.md", OUT_DIR / "各阶段问题与解决方案复盘.docx", None),
    ]

    for src, dst, imgs in targets:
        md_to_docx(src, dst, imgs)
        print(f"[OK] {dst.relative_to(ROOT)} ({dst.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
