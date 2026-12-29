# -*- coding: utf-8 -*-
"""
将 docs/ 与 reverse_analysis/ 中的 Markdown 交付文档批量转换为高颜值排版规范的 .docx 文件：
- 统一 A4 规范边距、页眉与动态页码页脚；
- 深海军蓝层级标题（一级标题带浅蓝微底纹与左侧蓝条，keep_with_next 防孤行）；
- 专业斑马纹表格（深蓝表头白字加粗、跨页重复表头、禁止行内跨页撕裂、单元格内边距）；
- 自动将 Mermaid 代码块替换为高清抗锯齿 PNG 流程图，并为所有图片提供居中排版与规范图注；
- 代码块（汇编/日志）带浅灰底纹框与 Consolas 等宽字体，引用块带左侧蓝条卡片样式。
"""

import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "deliverables"
FIG_DIR = ROOT / "docs" / "figures"


def set_run_font(run, name="Microsoft YaHei", size_pt=10.5, bold=False, italic=False, color_rgb=None):
    run.font.name = name
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:eastAsia"), name)
    rFonts.set(qn("w:ascii"), name)
    rFonts.set(qn("w:hAnsi"), name)
    run.font.size = Pt(size_pt)
    run.bold = bold
    run.italic = italic
    if color_rgb is not None:
        run.font.color.rgb = RGBColor(*color_rgb)


def set_para_shading_and_border(para, fill_hex=None, left_color=None, left_sz="18", bottom_color=None, bottom_sz="6", box_color=None):
    pPr = para._p.get_or_add_pPr()
    if fill_hex:
        shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
        pPr.append(shd)
    pBdr = OxmlElement("w:pBdr")
    has_bdr = False
    if left_color:
        el = parse_xml(f'<w:left {nsdecls("w")} w:val="single" w:sz="{left_sz}" w:space="8" w:color="{left_color}"/>')
        pBdr.append(el)
        has_bdr = True
    if bottom_color:
        el = parse_xml(f'<w:bottom {nsdecls("w")} w:val="single" w:sz="{bottom_sz}" w:space="6" w:color="{bottom_color}"/>')
        pBdr.append(el)
        has_bdr = True
    if box_color:
        for side in ("top", "right", "bottom"):
            el = parse_xml(f'<w:{side} {nsdecls("w")} w:val="single" w:sz="4" w:space="6" w:color="{box_color}"/>')
            pBdr.append(el)
        has_bdr = True
    if has_bdr:
        pPr.append(pBdr)


def set_cell_shading(cell, fill_hex: str):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    tcPr.append(shd)


def set_cell_margins(cell, top=80, bottom=80, left=110, right=110):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = parse_xml(
        f'<w:tcMar {nsdecls("w")}>'
        f'<w:top w:w="{top}" w:type="dxa"/>'
        f'<w:bottom w:w="{bottom}" w:type="dxa"/>'
        f'<w:left w:w="{left}" w:type="dxa"/>'
        f'<w:right w:w="{right}" w:type="dxa"/>'
        f"</w:tcMar>"
    )
    tcPr.append(tcMar)


def set_table_borders(table, color="CBD5E1"):
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="6" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="single" w:sz="8" w:space="0" w:color="1F4E79"/>'
        f'<w:left w:val="none"/>'
        f'<w:right w:val="none"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        f"</w:tblBorders>"
    )
    tblPr.append(borders)


def add_page_number_field(run):
    fldChar1 = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls("w"))
    instrText = parse_xml(r'<w:instrText %s xml:space="preserve"> PAGE </w:instrText>' % nsdecls("w"))
    fldChar2 = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls("w"))
    fldChar3 = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls("w"))
    run._r.append(fldChar1)
    run._r.append(instrText)
    run._r.append(fldChar2)
    run._r.append(fldChar3)


def setup_document(doc: Document):
    sec = doc.sections[0]
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    sec.top_margin = Cm(2.2)
    sec.bottom_margin = Cm(2.2)
    sec.left_margin = Cm(2.3)
    sec.right_margin = Cm(2.3)

    # 正文基础样式
    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)
    normal.paragraph_format.line_spacing = 1.25
    normal.paragraph_format.space_after = Pt(5)

    # 页眉
    header = sec.header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run("武汉大学 2026 年秋《软件安全》课程大作业 · 第 11 组")
    set_run_font(hr, size_pt=8.5, color_rgb=(0x64, 0x74, 0x8B))
    set_para_shading_and_border(hp, bottom_color="CBD5E1", bottom_sz="4")

    # 页脚居中页码
    footer = sec.footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = fp.add_run("第 ")
    set_run_font(r1, size_pt=8.5, color_rgb=(0x64, 0x74, 0x8B))
    r_pg = fp.add_run()
    set_run_font(r_pg, size_pt=8.5, color_rgb=(0x64, 0x74, 0x8B))
    add_page_number_field(r_pg)
    r2 = fp.add_run(" 页")
    set_run_font(r2, size_pt=8.5, color_rgb=(0x64, 0x74, 0x8B))


def add_rich_runs(para, text: str, base_size=10.5, base_color=(0x1E, 0x29, 0x3B)):
    """解析行内粗体 (**...**，支持内部含通配符 *)、行内代码 (`...`) 与 Markdown 链接 ([label](url))。"""
    text = re.sub(r"\[([^\]]+)\]\([^\)]+\)", r"\1", text)
    pattern = re.compile(r"(\*\*(?:(?!\*\*).)+\*\*|`[^`]+`)")
    pos = 0
    for m in pattern.finditer(text):
        if m.start() > pos:
            r = para.add_run(text[pos : m.start()])
            set_run_font(r, size_pt=base_size, color_rgb=base_color)
        tok = m.group(0)
        if tok.startswith("**") and tok.endswith("**"):
            inner = tok[2:-2].replace("`", "")
            r = para.add_run(inner)
            set_run_font(r, size_pt=base_size, bold=True, color_rgb=(0x0F, 0x17, 0x2A))
        elif tok.startswith("`") and tok.endswith("`"):
            r = para.add_run(tok[1:-1])
            set_run_font(r, name="Consolas", size_pt=max(8.5, base_size - 1.0), color_rgb=(0x1D, 0x4E, 0xD8))
        pos = m.end()
    if pos < len(text):
        r = para.add_run(text[pos:])
        set_run_font(r, size_pt=base_size, color_rgb=base_color)


def flush_table(doc: Document, rows: list[list[str]]):
    if not rows:
        return
    cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=cols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table)

    # 根据每列实际文本显示长度智能分配列宽（总宽 9300 dxa ≈ 16.4 cm）
    total_w = 9300
    col_weights = []
    for c_idx in range(cols):
        lens = []
        for r_idx, row in enumerate(rows):
            val = row[c_idx].strip() if c_idx < len(row) else ""
            # 中文字符按 2 算、ASCII 按 1 算
            wlen = sum(2 if ord(ch) > 127 else 1 for ch in val)
            lens.append(wlen if r_idx > 0 else max(wlen, 6))
        # 取前 80% 分位或均值平滑，防止单行极端值
        avg_len = sum(lens) / max(1, len(lens))
        max_len = max(lens) if lens else 6
        col_weights.append(max(8.0, min(110.0, avg_len * 0.65 + max_len * 0.35)))
    w_sum = sum(col_weights)
    col_widths = [max(750, int(round(total_w * w / w_sum))) for w in col_weights]
    # 修正取整差值到最宽列
    diff = total_w - sum(col_widths)
    widest = max(range(cols), key=lambda i: col_widths[i])
    col_widths[widest] += diff

    tblPr = table._tbl.tblPr
    tblPr.append(parse_xml(f'<w:tblW {nsdecls("w")} w:w="{total_w}" w:type="dxa"/>'))
    tblPr.append(parse_xml(f'<w:tblLayout {nsdecls("w")} w:type="fixed"/>'))

    # 同步更新 tblGrid 中的 gridCol 宽度，确保 Word 与 LibreOffice 均严格按比例渲染列宽
    tblGrid = table._tbl.tblGrid
    if tblGrid is not None:
        for old_gc in list(tblGrid):
            tblGrid.remove(old_gc)
        for cw in col_widths:
            tblGrid.append(parse_xml(f'<w:gridCol {nsdecls("w")} w:w="{cw}"/>'))

    for r_idx, row in enumerate(rows):
        tr = table.rows[r_idx]
        trPr = tr._tr.get_or_add_trPr()
        trPr.append(parse_xml(f'<w:cantSplit {nsdecls("w")}/>'))
        if r_idx == 0:
            trPr.append(parse_xml(f'<w:tblHeader {nsdecls("w")}/>'))

        for c_idx in range(cols):
            val = row[c_idx].strip() if c_idx < len(row) else ""
            cell = table.cell(r_idx, c_idx)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            tcPr = cell._tc.get_or_add_tcPr()
            for old_w in tcPr.findall(qn("w:tcW")):
                tcPr.remove(old_w)
            tcPr.append(parse_xml(f'<w:tcW {nsdecls("w")} w:w="{col_widths[c_idx]}" w:type="dxa"/>'))
            set_cell_margins(cell, top=58, bottom=58, left=95, right=95)
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.15
            if r_idx == 0:
                set_cell_shading(cell, "1F4E79")
                clean = re.sub(r"\[([^\]]+)\]\([^\)]+\)", r"\1", val).replace("**", "").replace("`", "")
                r = p.add_run(clean)
                set_run_font(r, size_pt=9.5, bold=True, color_rgb=(0xFF, 0xFF, 0xFF))
            else:
                if r_idx % 2 == 0:
                    set_cell_shading(cell, "F8FAFC")
                add_rich_runs(p, val, base_size=9.2, base_color=(0x1E, 0x29, 0x3B))

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(4)


def add_centered_image(doc: Document, img_path: Path, caption: str, width_inches: float = 6.0):
    if not img_path.exists():
        return
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(6)
    p_img.paragraph_format.space_after = Pt(3)
    p_img.paragraph_format.keep_with_next = True
    p_img.add_run().add_picture(str(img_path), width=Inches(width_inches))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(10)
    r = p_cap.add_run(caption)
    set_run_font(r, size_pt=9.0, bold=True, color_rgb=(0x47, 0x55, 0x69))


def md_to_docx(
    src_md: Path,
    dst_docx: Path,
    mermaid_figures: list[tuple[str, Path]] | None = None,
    extra_images: list[tuple[str, Path]] | None = None,
):
    doc = Document()
    setup_document(doc)

    lines = src_md.read_text(encoding="utf-8").splitlines()
    in_code = False
    code_lang = ""
    code_lines: list[str] = []
    table_rows: list[list[str]] = []
    quote_lines: list[str] = []
    mermaid_idx = 0

    def end_table():
        nonlocal table_rows
        if table_rows:
            flush_table(doc, table_rows)
            table_rows = []

    def end_quote():
        nonlocal quote_lines
        if quote_lines:
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.35)
            p.paragraph_format.right_indent = Cm(0.25)
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(8)
            p.paragraph_format.line_spacing = 1.25
            set_para_shading_and_border(p, fill_hex="F1F5F9", left_color="2563EB", left_sz="18")
            for idx, ql in enumerate(quote_lines):
                if idx > 0:
                    p.add_run("\n")
                add_rich_runs(p, ql, base_size=9.5, base_color=(0x33, 0x41, 0x55))
            quote_lines = []

    for raw in lines:
        line = raw.rstrip()

        if line.startswith("```"):
            end_table()
            end_quote()
            if not in_code:
                in_code = True
                code_lang = line[3:].strip().lower()
                code_lines = []
            else:
                in_code = False
                if code_lang == "mermaid" and mermaid_figures and mermaid_idx < len(mermaid_figures):
                    cap, fig_path = mermaid_figures[mermaid_idx]
                    mermaid_idx += 1
                    add_centered_image(doc, fig_path, cap, width_inches=6.2)
                else:
                    p = doc.add_paragraph()
                    p.paragraph_format.left_indent = Cm(0.25)
                    p.paragraph_format.right_indent = Cm(0.25)
                    p.paragraph_format.space_before = Pt(4)
                    p.paragraph_format.space_after = Pt(8)
                    p.paragraph_format.line_spacing = 1.08
                    set_para_shading_and_border(p, fill_hex="F8FAFC", left_color="475569", left_sz="12", box_color="E2E8F0")
                    run = p.add_run("\n".join(code_lines))
                    set_run_font(run, name="Consolas", size_pt=8.2, color_rgb=(0x1E, 0x29, 0x3B))
                code_lang = ""
            continue

        if in_code:
            code_lines.append(line)
            continue

        # 引用块合并为同一个美观卡片
        if line.startswith(">"):
            end_table()
            qtxt = line[1:].strip()
            if qtxt:
                quote_lines.append(qtxt)
            continue
        else:
            end_quote()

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
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(12)
            p.paragraph_format.keep_with_next = True
            set_para_shading_and_border(p, bottom_color="1B365D", bottom_sz="12")
            r = p.add_run(line[2:].strip().replace("`", ""))
            set_run_font(r, size_pt=17.5, bold=True, color_rgb=(0x1B, 0x36, 0x5D))
        elif line.startswith("## "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(12)
            p.paragraph_format.space_after = Pt(5)
            p.paragraph_format.keep_with_next = True
            set_para_shading_and_border(p, fill_hex="EEF4FA", left_color="1F4E79", left_sz="24")
            r = p.add_run(" " + line[3:].strip().replace("`", ""))
            set_run_font(r, size_pt=13.0, bold=True, color_rgb=(0x1B, 0x36, 0x5D))
        elif line.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(3.5)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(line[4:].strip().replace("`", ""))
            set_run_font(r, size_pt=11.2, bold=True, color_rgb=(0x1F, 0x4E, 0x79))
        elif line.startswith("#### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(line[5:].strip().replace("`", ""))
            set_run_font(r, size_pt=10.5, bold=True, color_rgb=(0x2B, 0x5B, 0x84))
        elif re.match(r"^(\s*)-\s+(.*)$", line):
            m_li = re.match(r"^(\s*)-\s+(.*)$", line)
            is_sub = len(m_li.group(1)) >= 2
            content = m_li.group(2).strip()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(1.05 if is_sub else 0.55)
            p.paragraph_format.first_line_indent = Cm(-0.35)
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(3.5)
            bullet = "◦  " if is_sub else "•  "
            rb = p.add_run(bullet)
            set_run_font(rb, size_pt=10.0, bold=True, color_rgb=(0x1F, 0x4E, 0x79))
            add_rich_runs(p, content, base_size=10.2)
        elif re.match(r"^\d+\.\s+", line):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.55)
            p.paragraph_format.first_line_indent = Cm(-0.45)
            p.paragraph_format.space_before = Pt(1.5)
            p.paragraph_format.space_after = Pt(4)
            add_rich_runs(p, line, base_size=10.2)
        else:
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(5)
            add_rich_runs(p, line, base_size=10.5)

    end_quote()
    end_table()

    if extra_images:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(14)
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.keep_with_next = True
        set_para_shading_and_border(p, fill_hex="EEF4FA", left_color="1F4E79", left_sz="24")
        r = p.add_run(" 附录：关键实机验收界面截图")
        set_run_font(r, size_pt=13.0, bold=True, color_rgb=(0x1B, 0x36, 0x5D))
        for caption, img_path in extra_images:
            add_centered_image(doc, img_path, caption, width_inches=5.7)

    dst_docx.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(dst_docx))


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    p0_dir = ROOT / "build" / "validation" / "p0-20261201-231800"
    shot_dir = ROOT / "build" / "validation" / "screenshots-20261229"

    overview_figs = [
        ("图 2-1：系统三端总体架构与通信裁决流程", FIG_DIR / "fig_arch_overview.png"),
        ("图 3-1：被管理端正向连接与明示授权状态机", FIG_DIR / "fig_auth_state.png"),
    ]
    ext1_figs = [
        ("图 3-1：拓展 1 三款程序「文件管理」模块核心流程对比", FIG_DIR / "fig_ext1_file_flow.png"),
        ("图 3-2：拓展 1 三款程序「进程控制」模块核心流程对比", FIG_DIR / "fig_ext1_proc_flow.png"),
    ]
    test_imgs = [
        ("图 1：Agent 被管理端明示授权提醒弹窗（分区展示内核验证的真实来源 IP/端口与对端自填信息）", shot_dir / "01_agent_consent_popup.png"),
        ("图 2：Agent 被管理端常驻【正被管理】状态主界面（显示连接四元组、实验根目录与断开按钮）", shot_dir / "02_agent_managed_state.png"),
        ("图 3：Guard 防护软件拦截裁决弹窗（PID/req_id、30 秒倒计时、记住同类操作与允许/拒绝）", shot_dir / "03_guard_decision_popup.png"),
        ("图 4：ControllerGui 管理端【文件管理】视图（浏览目录成功，支持下载/执行与心跳校验）", shot_dir / "04_controller_gui_files.png"),
        ("图 5：ControllerGui 管理端【进程控制】视图（实时枚举系统进程，支持启动与结束进程）", shot_dir / "05_controller_gui_procs.png"),
        ("图 6：Guard 防护软件主界面与实时审计日志（记录 HOOK_INSTALLED 及全部裁决明细）", shot_dir / "06_guard_main_audit.png"),
        ("图 7：Guard 人工拒绝浏览子目录后，GUI 明确标出拒绝对象并保留原目录与更新时间", p0_dir / "gui-denied.jpg"),
        ("图 8：Agent V2 通过 DXGI Desktop Duplication 远程抓屏实拍效果（2560×1440 清晰桌面）", shot_dir / "08_remote_screen_v2_dxgi.jpg"),
    ]

    targets = [
        (ROOT / "docs" / "提交的文件清单.md", OUT_DIR / "提交的文件清单.docx", None, None),
        (ROOT / "docs" / "概要设计文档.md", OUT_DIR / "概要设计文档.docx", overview_figs, None),
        (ROOT / "docs" / "测试文档.md", OUT_DIR / "测试文档.docx", None, test_imgs),
        (ROOT / "reverse_analysis" / "拓展1_逆向与指令级对比分析报告.md", OUT_DIR / "拓展1_逆向与指令级对比分析报告.docx", ext1_figs, None),
        (ROOT / "docs" / "拓展2_防护绕过与二次拦截分析报告.md", OUT_DIR / "拓展2_防护绕过与二次拦截分析报告.docx", None, None),
        (ROOT / "docs" / "附件3_小组完成情况评价表.md", OUT_DIR / "附件3_小组完成情况评价表.docx", None, None),
        (ROOT / "docs" / "附件4_软件安全大作业AI使用说明表.md", OUT_DIR / "附件4_软件安全大作业AI使用说明表.docx", None, None),
        (ROOT / "docs" / "各阶段问题与解决方案复盘.md", OUT_DIR / "各阶段问题与解决方案复盘.docx", None, None),
    ]

    for src, dst, m_figs, imgs in targets:
        md_to_docx(src, dst, mermaid_figures=m_figs, extra_images=imgs)
        print(f"[OK] {dst.relative_to(ROOT)} ({dst.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
