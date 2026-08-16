"""Render a Markdown report to PDF (Korean-capable), using reportlab.

Handles the subset of Markdown used in this project's docs: headings (#/##/###),
paragraphs, bullet lists, blockquotes, horizontal rules, fenced code blocks, and
pipe tables. Korean text is rendered with a system CJK font (AppleGothic on
macOS), so no LaTeX/pandoc is required.

Usage:
    python docs/build_pdf.py                 # benchmark/RESULTS.md -> docs/mcp-sentinel-report.pdf
    python docs/build_pdf.py SRC.md OUT.pdf
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# --- Korean-capable font ------------------------------------------------------
_FONT_CANDIDATES = [
    "/System/Library/Fonts/Supplemental/AppleGothic.ttf",
    "/Library/Fonts/AppleGothic.ttf",
    "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
]
FONT = "Body"
for _path in _FONT_CANDIDATES:
    if Path(_path).is_file():
        pdfmetrics.registerFont(TTFont(FONT, _path))
        # Map the same TTF to bold/italic so <b> tags don't error.
        pdfmetrics.registerFontFamily(FONT, normal=FONT, bold=FONT, italic=FONT, boldItalic=FONT)
        break
else:  # pragma: no cover
    FONT = "Helvetica"  # fallback (no Korean glyphs)

MONO = "Courier"

_styles = getSampleStyleSheet()


def _style(name, size, leading, color=colors.black, space_before=0, space_after=4, left=0):
    return ParagraphStyle(name, parent=_styles["Normal"], fontName=FONT, fontSize=size,
                          leading=leading, textColor=color, spaceBefore=space_before,
                          spaceAfter=space_after, leftIndent=left, alignment=TA_LEFT)


S_TITLE = _style("Title", 20, 26, colors.HexColor("#1a3c5e"), space_after=10)
S_H2 = _style("H2", 14, 19, colors.HexColor("#1a3c5e"), space_before=12, space_after=6)
S_H3 = _style("H3", 11.5, 16, colors.HexColor("#2b5a86"), space_before=8, space_after=4)
S_BODY = _style("BodyText2", 9.5, 14)
S_BULLET = _style("Bullet", 9.5, 14, left=12)
S_QUOTE = _style("Quote", 9, 13, colors.HexColor("#555555"), left=10, space_before=2, space_after=6)
S_CELL = _style("Cell", 8.5, 11.5, space_after=0)
S_CELL_H = _style("CellH", 8.5, 11.5, colors.white, space_after=0)


def inline(text: str) -> str:
    """Convert a subset of inline Markdown to reportlab mini-HTML (escaped)."""
    s = html.escape(text, quote=False)
    s = re.sub(r"`([^`]+)`", lambda m: f'<font face="{MONO}">{m.group(1)}</font>', s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", s)
    return s


def _is_table_sep(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{2,}:?", c.strip()) for c in cells)


def _split_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def build_table(rows: list[list[str]]) -> Table:
    header, *body = rows
    ncol = len(header)
    avail = A4[0] - 40 * mm
    col_w = [avail / ncol] * ncol
    data = [[Paragraph(inline(c), S_CELL_H) for c in header]]
    data += [[Paragraph(inline(c), S_CELL) for c in row] for row in body]
    t = Table(data, colWidths=col_w, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2b5a86")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f7fa")]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def parse(md: str) -> list:
    flow = []
    lines = md.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # fenced code block
        if stripped.startswith("```"):
            i += 1
            buf = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            flow.append(Preformatted("\n".join(buf), _style("Code", 8, 10.5, left=6), maxLineLength=110))
            flow.append(Spacer(1, 4))
            continue

        # table (consecutive | lines)
        if stripped.startswith("|") and "|" in stripped[1:]:
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(_split_row(lines[i]))
                i += 1
            rows = [r for r in block if not _is_table_sep(r)]
            if rows:
                flow.append(build_table(rows))
                flow.append(Spacer(1, 6))
            continue

        if not stripped:
            i += 1
            continue
        if stripped.startswith("# "):
            flow.append(Paragraph(inline(stripped[2:]), S_TITLE))
        elif stripped.startswith("## "):
            flow.append(Paragraph(inline(stripped[3:]), S_H2))
        elif stripped.startswith("### "):
            flow.append(Paragraph(inline(stripped[4:]), S_H3))
        elif re.fullmatch(r"-{3,}", stripped):
            flow.append(Spacer(1, 2))
            flow.append(HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#cccccc")))
            flow.append(Spacer(1, 4))
        elif stripped.startswith(("- ", "* ")):
            flow.append(Paragraph("&bull;&nbsp;" + inline(stripped[2:]), S_BULLET))
        elif stripped.startswith("> "):
            flow.append(Paragraph(inline(stripped[2:]), S_QUOTE))
        else:
            flow.append(Paragraph(inline(stripped), S_BODY))
        i += 1
    return flow


def main() -> None:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent.parent / "benchmark" / "RESULTS.md"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).parent / "mcp-sentinel-report.pdf"
    out.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(out), pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
        title="mcp-sentinel — Evaluation Report",
    )
    doc.build(parse(src.read_text(encoding="utf-8")))
    print(f"wrote {out}  ({out.stat().st_size} bytes, font={FONT})")


if __name__ == "__main__":
    main()
