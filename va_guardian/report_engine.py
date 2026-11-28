#!/usr/bin/env python3
"""
Vulnerability Assessment (VA) Report Engine (.DOCX & .PDF)
Matches the exact layout, typography, colors, callout boxes, placeholder boxes,
ASCII forensic watermark seal, and formal Indonesian audit structure of VA_Reports_DOCX/.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import html
import io
import math
import os
import re
import xml.sax.saxutils
import zipfile
from typing import Any

import cairo
import gi

gi.require_version("Pango", "1.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Pango, PangoCairo  # noqa: E402

from branding import (
    ASCII_WATERMARK_SEAL,
    DOCX_PAGE_FOOTER_TEXT,
    DOCX_PAGE_HEADER_TEXT,
    PDF_DIAGONAL_WATERMARK,
)
from scan_parser import TargetScanResult

ID_MONTHS = {
    1: "Januari", 2: "Februari", 3: "Maret", 4: "April",
    5: "Mei", 6: "Juni", 7: "Juli", 8: "Agustus",
    9: "September", 10: "Oktober", 11: "November", 12: "Desember",
}

INVALID_XML_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def format_indonesian_date(d: datetime.date | None = None) -> str:
    dt = d or datetime.date.today()
    return f"{dt.day:02d} {ID_MONTHS[dt.month]} {dt.year}"


def sanitize_xml_text(txt: Any) -> str:
    return INVALID_XML_CHAR_RE.sub("", str(txt))


def xml_escape(txt: Any) -> str:
    return xml.sax.saxutils.escape(sanitize_xml_text(txt))


def safe_filename_slug(name: str, max_len: int = 80) -> str:
    cleaned = "".join(c if c.isalnum() or c in ".-_" else "_" for c in name).strip("._")
    if not cleaned:
        cleaned = "target"
    if len(cleaned) <= max_len:
        return cleaned
    digest = hashlib.sha1(name.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{cleaned[: max_len - 9]}_{digest}"


def clamp_cell(txt: Any, limit: int = 1400, max_lines: int = 24) -> str:
    s = sanitize_xml_text(txt)
    lines = s.splitlines()
    if len(lines) > max_lines:
        s = "\n".join(lines[:max_lines]) + "\n... [baris diringkas untuk tata letak]"
    if len(s) <= limit:
        return s
    return s[: limit - 35] + "\n... [terpotong untuk tata letak]"


def hex_to_rgb(hex_str: str) -> tuple[float, float, float]:
    h = hex_str.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))


# ==============================================================================
# OOXML (.DOCX) BUILDERS — IDENTICAL TO VA_Reports_DOCX STYLE + ASCII SEAL
# ==============================================================================

def _runs_with_newlines(text: str, rpr_xml: str) -> str:
    lines = sanitize_xml_text(text).split("\n")
    runs = []
    for idx, line in enumerate(lines):
        br = "<w:br/>" if idx > 0 else ""
        runs.append(
            f'<w:r>{rpr_xml}{br}<w:t xml:space="preserve">{xml_escape(line)}</w:t></w:r>'
        )
    return "".join(runs)


def make_p(text: str, bold: bool = False, italic: bool = False, size: int = 22, color: str = "333333", align: str = "left", space_before: int = 0, space_after: int = 120) -> str:
    align_xml = f'<w:jc w:val="{align}"/>' if align != "left" else ""
    b_xml = "<w:b/>" if bold else ""
    i_xml = "<w:i/>" if italic else ""
    rpr_xml = f'<w:rPr>{b_xml}{i_xml}<w:sz w:val="{size}"/><w:color w:val="{color}"/></w:rPr>'
    return (
        f'<w:p><w:pPr><w:spacing w:before="{space_before}" w:after="{space_after}"/>{align_xml}</w:pPr>'
        + _runs_with_newlines(text, rpr_xml)
        + "</w:p>"
    )


def make_heading_1(text: str) -> str:
    return f'''<w:p>
  <w:pPr>
    <w:keepNext/>
    <w:spacing w:before="360" w:after="160"/>
    <w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="1E3A8A"/></w:pBdr>
  </w:pPr>
  <w:r>
    <w:rPr><w:b/><w:sz w:val="32"/><w:color w:val="0F172A"/></w:rPr>
    <w:t xml:space="preserve">{xml_escape(text)}</w:t>
  </w:r>
</w:p>'''


def make_heading_2(text: str) -> str:
    return f'''<w:p>
  <w:pPr>
    <w:keepNext/>
    <w:spacing w:before="240" w:after="100"/>
  </w:pPr>
  <w:r>
    <w:rPr><w:b/><w:sz w:val="26"/><w:color w:val="1E3A8A"/></w:rPr>
    <w:t xml:space="preserve">{xml_escape(text)}</w:t>
  </w:r>
</w:p>'''


def _cell_paragraphs(cell_text: str, size: int = 19, color: str = "334155", bold: bool = False) -> str:
    b_xml = "<w:b/>" if bold else ""
    lines = clamp_cell(cell_text).split("\n")
    ps = []
    for i, ln in enumerate(lines):
        after = "40" if i < len(lines) - 1 else "0"
        ps.append(
            f'<w:p><w:pPr><w:spacing w:after="{after}"/></w:pPr>'
            f'<w:r><w:rPr>{b_xml}<w:sz w:val="{size}"/><w:color w:val="{color}"/></w:rPr>'
            f'<w:t xml:space="preserve">{xml_escape(ln)}</w:t></w:r></w:p>'
        )
    return "".join(ps)


def make_table(headers: list[str], rows: list[list[str]], col_widths: list[int] | None = None) -> str:
    if not col_widths:
        total_w = 9500
        w_per_col = total_w // len(headers)
        col_widths = [w_per_col] * len(headers)

    xml_out = [
        "<w:tbl>",
        "  <w:tblPr>",
        '    <w:tblW w:w="9500" w:type="dxa"/>',
        "    <w:tblBorders>",
        '      <w:top w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
        '      <w:left w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
        '      <w:bottom w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
        '      <w:right w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
        '      <w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>',
        '      <w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>',
        "    </w:tblBorders>",
        "  </w:tblPr>",
    ]

    xml_out.append("  <w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>")
    for h, w in zip(headers, col_widths):
        xml_out.append(
            f'''    <w:tc>
      <w:tcPr>
        <w:tcW w:w="{w}" w:type="dxa"/>
        <w:shd w:val="clear" w:color="auto" w:fill="0F172A"/>
        <w:tcMar><w:top w:w="140" w:type="dxa"/><w:bottom w:w="140" w:type="dxa"/><w:left w:w="160" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tcMar>
      </w:tcPr>
      {_cell_paragraphs(h, size=20, color="FFFFFF", bold=True)}
    </w:tc>'''
        )
    xml_out.append("  </w:tr>")

    for r_idx, row in enumerate(rows):
        bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        xml_out.append("  <w:tr><w:trPr><w:cantSplit/></w:trPr>")
        for c, w in zip(row, col_widths):
            xml_out.append(
                f'''    <w:tc>
      <w:tcPr>
        <w:tcW w:w="{w}" w:type="dxa"/>
        <w:shd w:val="clear" w:color="auto" w:fill="{bg}"/>
        <w:tcMar><w:top w:w="120" w:type="dxa"/><w:bottom w:w="120" w:type="dxa"/><w:left w:w="160" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tcMar>
      </w:tcPr>
      {_cell_paragraphs(str(c), size=19, color="334155", bold=False)}
    </w:tc>'''
            )
        xml_out.append("  </w:tr>")

    xml_out.append("</w:tbl>")
    return "\n".join(xml_out)


CALLOUT_COLORS = {
    "danger": ("EF4444", "FEF2F2", "991B1B"),
    "warning": ("F59E0B", "FFFBEB", "92400E"),
    "info": ("3B82F6", "EFF6FF", "1E40AF"),
    "success": ("10B981", "ECFDF5", "065F46"),
}


def make_callout(title: str, text: str, callout_type: str = "danger") -> str:
    bdr_col, bg_col, text_col = CALLOUT_COLORS.get(callout_type, CALLOUT_COLORS["info"])
    body_runs = _runs_with_newlines(text, '<w:rPr><w:sz w:val="19"/><w:color w:val="334155"/></w:rPr>')
    return f'''<w:tbl>
  <w:tblPr>
    <w:tblW w:w="9500" w:type="dxa"/>
    <w:tblBorders>
      <w:top w:val="none"/>
      <w:left w:val="single" w:sz="24" w:space="0" w:color="{bdr_col}"/>
      <w:bottom w:val="none"/>
      <w:right w:val="none"/>
    </w:tblBorders>
  </w:tblPr>
  <w:tr><w:trPr><w:cantSplit/></w:trPr>
    <w:tc>
      <w:tcPr>
        <w:tcW w:w="9500" w:type="dxa"/>
        <w:shd w:val="clear" w:color="auto" w:fill="{bg_col}"/>
        <w:tcMar><w:top w:w="160" w:type="dxa"/><w:bottom w:w="160" w:type="dxa"/><w:left w:w="200" w:type="dxa"/><w:right w:w="200" w:type="dxa"/></w:tcMar>
      </w:tcPr>
      <w:p>
        <w:pPr><w:spacing w:after="60"/></w:pPr>
        <w:r><w:rPr><w:b/><w:sz w:val="21"/><w:color w:val="{text_col}"/></w:rPr><w:t xml:space="preserve">{xml_escape(title)}</w:t></w:r>
      </w:p>
      <w:p>
        <w:pPr><w:spacing w:after="0"/></w:pPr>
        {body_runs}
      </w:p>
    </w:tc>
  </w:tr>
</w:tbl>'''


def make_screenshot_placeholder(fig_num: str, title: str, clue: str) -> str:
    return f'''<w:tbl>
  <w:tblPr>
    <w:tblW w:w="9500" w:type="dxa"/>
    <w:tblBorders>
      <w:top w:val="dashed" w:sz="12" w:space="0" w:color="94A3B8"/>
      <w:left w:val="dashed" w:sz="12" w:space="0" w:color="94A3B8"/>
      <w:bottom w:val="dashed" w:sz="12" w:space="0" w:color="94A3B8"/>
      <w:right w:val="dashed" w:sz="12" w:space="0" w:color="94A3B8"/>
    </w:tblBorders>
  </w:tblPr>
  <w:tr><w:trPr><w:cantSplit/></w:trPr>
    <w:tc>
      <w:tcPr>
        <w:tcW w:w="9500" w:type="dxa"/>
        <w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/>
        <w:tcMar><w:top w:w="280" w:type="dxa"/><w:bottom w:w="280" w:type="dxa"/><w:left w:w="260" w:type="dxa"/><w:right w:w="260" w:type="dxa"/></w:tcMar>
      </w:tcPr>
      <w:p>
        <w:pPr><w:jc w:val="center"/><w:spacing w:after="80"/></w:pPr>
        <w:r><w:rPr><w:b/><w:sz w:val="20"/><w:color w:val="64748B"/></w:rPr><w:t xml:space="preserve">[ KOTAK DOKUMENTASI BUKTI — TEMPELKAN SCREENSHOT DI SINI ]</w:t></w:r>
      </w:p>
      <w:p>
        <w:pPr><w:jc w:val="center"/><w:spacing w:after="80"/></w:pPr>
        <w:r><w:rPr><w:b/><w:sz w:val="22"/><w:color w:val="0F172A"/></w:rPr><w:t xml:space="preserve">{xml_escape(fig_num)}: {xml_escape(title)}</w:t></w:r>
      </w:p>
      <w:p>
        <w:pPr><w:jc w:val="left"/><w:spacing w:after="0"/></w:pPr>
        <w:r><w:rPr><w:b/><w:sz w:val="18"/><w:color w:val="0284C7"/></w:rPr><w:t xml:space="preserve">PETUNJUK PENGISIAN SCREENSHOT (CLUE): </w:t></w:r>
        <w:r><w:rPr><w:i/><w:sz w:val="18"/><w:color w:val="475569"/></w:rPr><w:t xml:space="preserve">{xml_escape(clue)}</w:t></w:r>
      </w:p>
    </w:tc>
  </w:tr>
</w:tbl>'''


def _to_png_bytes(img_bytes: bytes, ext: str) -> bytes | None:
    """Ensure image bytes are valid PNG for Cairo PDF embedding."""
    if ext == "png" and img_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return img_bytes
    try:
        from PIL import Image

        buf = io.BytesIO()
        with Image.open(io.BytesIO(img_bytes)) as im:
            im.convert("RGBA").save(buf, format="PNG")
        return buf.getvalue()
    except Exception:
        pass
    try:
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf

        loader = GdkPixbuf.PixbufLoader()
        loader.write(img_bytes)
        loader.close()
        pixbuf = loader.get_pixbuf()
        if pixbuf:
            ok, out_bytes = pixbuf.save_to_bufferv("png", [], [])
            if ok:
                return bytes(out_bytes)
    except Exception:
        pass
    return None


def make_screenshot_evidence(
    fig_num: str,
    title: str,
    clue: str,
    rel_id: str,
    width_px: int,
    height_px: int,
    img_filename: str,
    doc_pr_id: int = 1,
) -> str:
    """OOXML PoC evidence box containing an embedded PNG/JPG screenshot via DrawingML."""
    max_cx = 5100000  # ~5.58 in (fits cleanly inside 9500 dxa cell)
    max_cy = 3400000  # ~3.72 in
    w = max(1, width_px or 800)
    h = max(1, height_px or 450)
    scale = min(max_cx / (w * 9525), max_cy / (h * 9525), 1.0)
    cx = max(914400, int(w * 9525 * scale))
    cy = max(600000, int(h * 9525 * scale))
    safe_name = xml_escape(img_filename or f"poc_{doc_pr_id}.png")

    drawing_xml = f'''<w:drawing>
  <wp:inline distT="0" distB="0" distL="0" distR="0">
    <wp:extent cx="{cx}" cy="{cy}"/>
    <wp:effectExtent l="0" t="0" r="0" b="0"/>
    <wp:docPr id="{doc_pr_id}" name="{safe_name}"/>
    <wp:cNvGraphicFramePr>
      <a:graphicFrameLocks noChangeAspect="1"/>
    </wp:cNvGraphicFramePr>
    <a:graphic>
      <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <pic:pic>
          <pic:nvPicPr>
            <pic:cNvPr id="{doc_pr_id}" name="{safe_name}"/>
            <pic:cNvPicPr/>
          </pic:nvPicPr>
          <pic:blipFill>
            <a:blip r:embed="{xml_escape(rel_id)}"/>
            <a:stretch><a:fillRect/></a:stretch>
          </pic:blipFill>
          <pic:spPr>
            <a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>
            <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          </pic:spPr>
        </pic:pic>
      </a:graphicData>
    </a:graphic>
  </wp:inline>
</w:drawing>'''

    return f'''<w:tbl>
  <w:tblPr>
    <w:tblW w:w="9500" w:type="dxa"/>
    <w:tblBorders>
      <w:top w:val="single" w:sz="8" w:space="0" w:color="3B82F6"/>
      <w:left w:val="single" w:sz="8" w:space="0" w:color="3B82F6"/>
      <w:bottom w:val="single" w:sz="8" w:space="0" w:color="3B82F6"/>
      <w:right w:val="single" w:sz="8" w:space="0" w:color="3B82F6"/>
    </w:tblBorders>
  </w:tblPr>
  <w:tr><w:trPr><w:cantSplit/></w:trPr>
    <w:tc>
      <w:tcPr>
        <w:tcW w:w="9500" w:type="dxa"/>
        <w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/>
        <w:tcMar><w:top w:w="180" w:type="dxa"/><w:bottom w:w="180" w:type="dxa"/><w:left w:w="220" w:type="dxa"/><w:right w:w="220" w:type="dxa"/></w:tcMar>
      </w:tcPr>
      <w:p>
        <w:pPr><w:jc w:val="center"/><w:spacing w:after="100"/></w:pPr>
        <w:r><w:rPr><w:b/><w:sz w:val="21"/><w:color w:val="0F172A"/></w:rPr><w:t xml:space="preserve">{xml_escape(fig_num)}: {xml_escape(title)}</w:t></w:r>
      </w:p>
      <w:p>
        <w:pPr><w:jc w:val="center"/><w:spacing w:after="100"/></w:pPr>
        <w:r>{drawing_xml}</w:r>
      </w:p>
      <w:p>
        <w:pPr><w:jc w:val="left"/><w:spacing w:after="0"/></w:pPr>
        <w:r><w:rPr><w:b/><w:sz w:val="17"/><w:color w:val="0284C7"/></w:rPr><w:t xml:space="preserve">BUKTI VISUAL TERLAMPIR ({safe_name}): </w:t></w:r>
        <w:r><w:rPr><w:i/><w:sz w:val="17"/><w:color w:val="475569"/></w:rPr><w:t xml:space="preserve">{xml_escape(clue)}</w:t></w:r>
      </w:p>
    </w:tc>
  </w:tr>
</w:tbl>'''


def make_cover_logo(rel_id: str, width_px: int, height_px: int, doc_pr_id: int = 99) -> str:
    """Centered OOXML DrawingML paragraph for institution/CSIRT cover logo."""
    max_cx = 1600000  # ~1.75 in
    max_cy = 1100000  # ~1.20 in
    w = max(1, width_px or 300)
    h = max(1, height_px or 150)
    scale = min(max_cx / (w * 9525), max_cy / (h * 9525), 1.0)
    cx = max(300000, int(w * 9525 * scale))
    cy = max(300000, int(h * 9525 * scale))
    return f'''<w:p>
  <w:pPr><w:jc w:val="center"/><w:spacing w:before="60" w:after="160"/></w:pPr>
  <w:r>
    <w:drawing>
      <wp:inline distT="0" distB="0" distL="0" distR="0">
        <wp:extent cx="{cx}" cy="{cy}"/>
        <wp:effectExtent l="0" t="0" r="0" b="0"/>
        <wp:docPr id="{doc_pr_id}" name="InstansiLogo"/>
        <wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>
        <a:graphic>
          <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
            <pic:pic>
              <pic:nvPicPr><pic:cNvPr id="{doc_pr_id}" name="InstansiLogo"/><pic:cNvPicPr/></pic:nvPicPr>
              <pic:blipFill><a:blip r:embed="{xml_escape(rel_id)}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>
              <pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>
            </pic:pic>
          </a:graphicData>
        </a:graphic>
      </wp:inline>
    </w:drawing>
  </w:r>
</w:p>'''


def make_ascii_seal(stamp_text: str) -> str:
    """Monospace dark-navy ASCII forensic watermark box for DOCX."""
    lines = stamp_text.splitlines()
    ps = []
    for i, ln in enumerate(lines):
        after = "20" if i < len(lines) - 1 else "0"
        ps.append(
            f'<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:after="{after}"/></w:pPr>'
            f'<w:r><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:cs="Courier New"/>'
            f'<w:b/><w:sz w:val="13"/><w:color w:val="38BDF8"/></w:rPr>'
            f'<w:t xml:space="preserve">{xml_escape(ln)}</w:t></w:r></w:p>'
        )
    return f'''<w:tbl>
  <w:tblPr>
    <w:tblW w:w="9500" w:type="dxa"/>
    <w:tblBorders>
      <w:top w:val="single" w:sz="8" w:space="0" w:color="1E3A8A"/>
      <w:left w:val="single" w:sz="8" w:space="0" w:color="1E3A8A"/>
      <w:bottom w:val="single" w:sz="8" w:space="0" w:color="1E3A8A"/>
      <w:right w:val="single" w:sz="8" w:space="0" w:color="1E3A8A"/>
    </w:tblBorders>
  </w:tblPr>
  <w:tr><w:trPr><w:cantSplit/></w:trPr>
    <w:tc>
      <w:tcPr>
        <w:tcW w:w="9500" w:type="dxa"/>
        <w:shd w:val="clear" w:color="auto" w:fill="0F172A"/>
        <w:tcMar><w:top w:w="140" w:type="dxa"/><w:bottom w:w="140" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar>
      </w:tcPr>
      {"".join(ps)}
    </w:tc>
  </w:tr>
</w:tbl>'''


def save_docx(
    file_path: str,
    body_xml_list: list[str],
    doc_title: str = "Vulnerability Assessment Report",
    media_items: list[tuple[str, bytes, str]] | None = None,
) -> None:
    media_list = media_items or []
    extra_types = []
    exts_seen = {ext for _, _, ext in media_list}
    if "png" in exts_seen:
        extra_types.append('  <Default Extension="png" ContentType="image/png"/>')
    if "jpg" in exts_seen or "jpeg" in exts_seen:
        extra_types.append('  <Default Extension="jpg" ContentType="image/jpeg"/>')
        extra_types.append('  <Default Extension="jpeg" ContentType="image/jpeg"/>')

    content_types = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
{chr(10).join(extra_types)}
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-officedocument.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>'''

    rels = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>'''

    media_rels = []
    for idx, (m_name, _, _) in enumerate(media_list, start=4):
        media_rels.append(
            f'  <Relationship Id="rId{idx}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{xml_escape(m_name)}"/>'
        )

    doc_rels = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
{chr(10).join(media_rels)}
</Relationships>'''

    header_xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p>
    <w:pPr>
      <w:jc w:val="right"/>
      <w:pBdr><w:bottom w:val="single" w:sz="4" w:space="3" w:color="CBD5E1"/></w:pBdr>
    </w:pPr>
    <w:r>
      <w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:b/><w:sz w:val="15"/><w:color w:val="64748B"/></w:rPr>
      <w:t xml:space="preserve">{xml_escape(DOCX_PAGE_HEADER_TEXT)}</w:t>
    </w:r>
  </w:p>
</w:hdr>'''

    footer_xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p>
    <w:pPr>
      <w:jc w:val="center"/>
      <w:pBdr><w:top w:val="single" w:sz="4" w:space="3" w:color="CBD5E1"/></w:pBdr>
    </w:pPr>
    <w:r>
      <w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="15"/><w:color w:val="64748B"/></w:rPr>
      <w:t xml:space="preserve">{xml_escape(DOCX_PAGE_FOOTER_TEXT)}  |  Halaman </w:t>
    </w:r>
    <w:fldSimple w:instr="PAGE"/>
    <w:r>
      <w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="15"/><w:color w:val="64748B"/></w:rPr>
      <w:t xml:space="preserve"> dari </w:t>
    </w:r>
    <w:fldSimple w:instr="NUMPAGES"/>
  </w:p>
</w:ftr>'''

    styles = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>
        <w:sz w:val="22"/>
        <w:szCs w:val="22"/>
        <w:lang w:val="id-ID"/>
      </w:rPr>
    </w:rPrDefault>
  </w:docDefaults>
</w:styles>'''

    core_props = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>{xml_escape(doc_title)}</dc:title>
  <dc:creator>Lead Cyber Security Auditor &amp; QA/QC Principal</dc:creator>
  <cp:lastModifiedBy>VA-GUARDIAN Forensic VA Engine</cp:lastModifiedBy>
</cp:coreProperties>'''

    app_props = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <Application>Microsoft Office Word</Application>
</Properties>'''

    body_combined = "\n".join(body_xml_list)
    body_combined += (
        '<w:sectPr xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<w:headerReference w:type="default" r:id="rId2"/>'
        '<w:footerReference w:type="default" r:id="rId3"/>'
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720"/>'
        "</w:sectPr>"
    )

    doc_xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
  <w:body>
{body_combined}
  </w:body>
</w:document>'''

    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    with zipfile.ZipFile(file_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/_rels/document.xml.rels", doc_rels)
        z.writestr("word/header1.xml", header_xml)
        z.writestr("word/footer1.xml", footer_xml)
        z.writestr("word/document.xml", doc_xml)
        z.writestr("word/styles.xml", styles)
        z.writestr("docProps/core.xml", core_props)
        z.writestr("docProps/app.xml", app_props)
        for m_name, m_bytes, _ in media_list:
            z.writestr(f"word/media/{m_name}", m_bytes)


# ==============================================================================
# NATIVE VECTOR PDF RENDERER (PangoCairo A4 + Diagonal Watermark + ASCII Seal)
# ==============================================================================

class PDFRenderer:
    PAGE_W = 595.28
    PAGE_H = 841.89
    MARGIN_X = 48.0
    MARGIN_TOP = 54.0
    MARGIN_BOTTOM = 54.0
    CONTENT_W = PAGE_W - 2 * MARGIN_X

    def __init__(
        self,
        file_path_or_stream: str | io.BytesIO,
        footer_label: str = "SANGAT RAHASIA / RESTRICTED",
        total_pages: int | None = None,
    ):
        if isinstance(file_path_or_stream, str):
            os.makedirs(os.path.dirname(file_path_or_stream), exist_ok=True)
        self.surface = cairo.PDFSurface(file_path_or_stream, self.PAGE_W, self.PAGE_H)
        self.cr = cairo.Context(self.surface)
        self.footer_label = footer_label
        self.total_pages = total_pages
        self.page_num = 1
        self.y = self.MARGIN_TOP
        self._draw_page_chrome()

    def _draw_diagonal_watermark(self) -> None:
        self.cr.save()
        self.cr.translate(self.PAGE_W / 2.0, self.PAGE_H / 2.0)
        self.cr.rotate(-math.pi / 4.2)
        wm_layout = PangoCairo.create_layout(self.cr)
        wm_layout.set_font_description(Pango.FontDescription("Monospace Bold 26"))
        wm_layout.set_text(PDF_DIAGONAL_WATERMARK, -1)
        _, wm_ext = wm_layout.get_pixel_extents()
        self.cr.set_source_rgba(0.12, 0.23, 0.54, 0.055)
        self.cr.move_to(-wm_ext.width / 2.0, -wm_ext.height / 2.0)
        PangoCairo.show_layout(self.cr, wm_layout)
        self.cr.restore()

    def _draw_page_chrome(self) -> None:
        self.cr.save()
        hdr_layout = PangoCairo.create_layout(self.cr)
        hdr_layout.set_font_description(Pango.FontDescription("Monospace Bold 7.2"))
        hdr_layout.set_text(DOCX_PAGE_HEADER_TEXT, -1)
        self.cr.set_source_rgb(*hex_to_rgb("64748B"))
        self.cr.move_to(self.MARGIN_X, 24.0)
        PangoCairo.show_layout(self.cr, hdr_layout)
        self.cr.set_source_rgb(*hex_to_rgb("CBD5E1"))
        self.cr.set_line_width(0.5)
        self.cr.move_to(self.MARGIN_X, 36.0)
        self.cr.line_to(self.PAGE_W - self.MARGIN_X, 36.0)
        self.cr.stroke()
        self.cr.restore()

        self.cr.save()
        self.cr.set_source_rgb(*hex_to_rgb("CBD5E1"))
        self.cr.set_line_width(0.6)
        self.cr.move_to(self.MARGIN_X, self.PAGE_H - 34)
        self.cr.line_to(self.PAGE_W - self.MARGIN_X, self.PAGE_H - 34)
        self.cr.stroke()

        layout = PangoCairo.create_layout(self.cr)
        layout.set_font_description(Pango.FontDescription("Monospace 7.5"))
        page_lbl = f"Halaman {self.page_num} dari {self.total_pages}" if self.total_pages else f"Halaman {self.page_num}"
        layout.set_text(f"{self.footer_label}  |  {page_lbl}", -1)
        self.cr.set_source_rgb(*hex_to_rgb("64748B"))
        self.cr.move_to(self.MARGIN_X, self.PAGE_H - 28)
        PangoCairo.show_layout(self.cr, layout)
        self.cr.restore()

    def new_page(self) -> None:
        self._draw_diagonal_watermark()
        self.surface.show_page()
        self.page_num += 1
        self.y = self.MARGIN_TOP
        self._draw_page_chrome()

    def ensure_space(self, needed_h: float) -> None:
        if self.y + needed_h > self.PAGE_H - self.MARGIN_BOTTOM:
            self.new_page()

    def _make_layout(self, text: str, font_desc: str, width: float, align: str = "left") -> tuple[Pango.Layout, float]:
        layout = PangoCairo.create_layout(self.cr)
        layout.set_font_description(Pango.FontDescription(font_desc))
        layout.set_width(int(width * Pango.SCALE))
        layout.set_wrap(Pango.WrapMode.WORD_CHAR)
        if align == "center":
            layout.set_alignment(Pango.Alignment.CENTER)
        elif align == "right":
            layout.set_alignment(Pango.Alignment.RIGHT)
        else:
            layout.set_alignment(Pango.Alignment.LEFT)
        layout.set_text(sanitize_xml_text(text), -1)
        _, logical = layout.get_pixel_extents()
        return layout, float(logical.height)

    def add_p(self, text: str, bold: bool = False, italic: bool = False, size_pt: float = 10.0, color: str = "333333", align: str = "left", space_before: float = 0, space_after: float = 6) -> None:
        if not text:
            self.y += space_before + space_after
            return
        style = ("Bold " if bold else "") + ("Italic " if italic else "")
        font = f"Sans {style}{size_pt}".strip()
        layout, h = self._make_layout(text, font, self.CONTENT_W, align)
        self.ensure_space(space_before + h + space_after)
        self.y += space_before
        self.cr.set_source_rgb(*hex_to_rgb(color))
        self.cr.move_to(self.MARGIN_X, self.y)
        PangoCairo.show_layout(self.cr, layout)
        self.y += h + space_after

    def add_heading_1(self, text: str) -> None:
        layout, h = self._make_layout(text, "Sans Bold 12.5", self.CONTENT_W)
        # Keep heading attached to at least ~4 lines of following body/table content
        self.ensure_space(16 + h + 105)
        self.y += 12
        self.cr.set_source_rgb(*hex_to_rgb("0F172A"))
        self.cr.move_to(self.MARGIN_X, self.y)
        PangoCairo.show_layout(self.cr, layout)
        self.y += h + 4
        self.cr.set_source_rgb(*hex_to_rgb("1E3A8A"))
        self.cr.set_line_width(1.5)
        self.cr.move_to(self.MARGIN_X, self.y)
        self.cr.line_to(self.PAGE_W - self.MARGIN_X, self.y)
        self.cr.stroke()
        self.y += 10

    def add_heading_2(self, text: str) -> None:
        layout, h = self._make_layout(text, "Sans Bold 10.8", self.CONTENT_W)
        # Keep subheading attached to at least 55pt of following content
        self.ensure_space(12 + h + 55)
        self.y += 9
        self.cr.set_source_rgb(*hex_to_rgb("1E3A8A"))
        self.cr.move_to(self.MARGIN_X, self.y)
        PangoCairo.show_layout(self.cr, layout)
        self.y += h + 6

    def add_callout(self, title: str, text: str, callout_type: str = "danger") -> None:
        bdr_col, bg_col, text_col = CALLOUT_COLORS.get(callout_type, CALLOUT_COLORS["info"])
        pad_x, pad_y = 12.0, 9.0
        inner_w = self.CONTENT_W - 2 * pad_x
        l_title, h_title = self._make_layout(title, "Sans Bold 9.5", inner_w)
        l_text, h_text = self._make_layout(text, "Sans 8.8", inner_w)
        box_h = pad_y * 2 + h_title + 4 + h_text
        self.ensure_space(box_h + 10)

        self.cr.set_source_rgb(*hex_to_rgb(bg_col))
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.fill()

        self.cr.set_source_rgb(*hex_to_rgb(bdr_col))
        self.cr.rectangle(self.MARGIN_X, self.y, 4.0, box_h)
        self.cr.fill()

        self.cr.set_source_rgb(*hex_to_rgb(text_col))
        self.cr.move_to(self.MARGIN_X + pad_x, self.y + pad_y)
        PangoCairo.show_layout(self.cr, l_title)

        self.cr.set_source_rgb(*hex_to_rgb("334155"))
        self.cr.move_to(self.MARGIN_X + pad_x, self.y + pad_y + h_title + 4)
        PangoCairo.show_layout(self.cr, l_text)
        self.y += box_h + 10

    def add_ascii_seal(self, stamp_text: str) -> None:
        pad_x, pad_y = 10.0, 9.0
        inner_w = self.CONTENT_W - 2 * pad_x
        layout = PangoCairo.create_layout(self.cr)
        layout.set_font_description(Pango.FontDescription("Monospace Bold 6.5"))
        layout.set_width(int(inner_w * Pango.SCALE))
        layout.set_alignment(Pango.Alignment.CENTER)
        layout.set_text(stamp_text, -1)
        _, logical = layout.get_pixel_extents()
        box_h = pad_y * 2 + float(logical.height)
        self.ensure_space(box_h + 10)

        self.cr.set_source_rgb(*hex_to_rgb("0F172A"))
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.fill()

        self.cr.set_source_rgb(*hex_to_rgb("1E3A8A"))
        self.cr.set_line_width(1.2)
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.stroke()

        self.cr.set_source_rgb(*hex_to_rgb("38BDF8"))
        self.cr.move_to(self.MARGIN_X + pad_x, self.y + pad_y)
        PangoCairo.show_layout(self.cr, layout)
        self.y += box_h + 10

    def add_screenshot_placeholder(self, fig_num: str, title: str, clue: str) -> None:
        pad_x, pad_y = 14.0, 12.0
        inner_w = self.CONTENT_W - 2 * pad_x
        l_tag, h_tag = self._make_layout("[ KOTAK DOKUMENTASI BUKTI — TEMPELKAN SCREENSHOT DI SINI ]", "Sans Bold 8.5", inner_w, "center")
        l_title, h_title = self._make_layout(f"{fig_num}: {title}", "Sans Bold 9.5", inner_w, "center")
        l_clue, h_clue = self._make_layout(f"PETUNJUK PENGISIAN SCREENSHOT (CLUE): {clue}", "Sans Italic 8.2", inner_w, "left")
        box_h = pad_y * 2 + h_tag + 5 + h_title + 6 + h_clue
        self.ensure_space(box_h + 10)

        self.cr.set_source_rgb(*hex_to_rgb("F8FAFC"))
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.fill()

        self.cr.save()
        self.cr.set_source_rgb(*hex_to_rgb("94A3B8"))
        self.cr.set_line_width(1.0)
        self.cr.set_dash([4.0, 3.0])
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.stroke()
        self.cr.restore()

        cur_y = self.y + pad_y
        self.cr.set_source_rgb(*hex_to_rgb("64748B"))
        self.cr.move_to(self.MARGIN_X + pad_x, cur_y)
        PangoCairo.show_layout(self.cr, l_tag)
        cur_y += h_tag + 5

        self.cr.set_source_rgb(*hex_to_rgb("0F172A"))
        self.cr.move_to(self.MARGIN_X + pad_x, cur_y)
        PangoCairo.show_layout(self.cr, l_title)
        cur_y += h_title + 6

        self.cr.set_source_rgb(*hex_to_rgb("475569"))
        self.cr.move_to(self.MARGIN_X + pad_x, cur_y)
        PangoCairo.show_layout(self.cr, l_clue)
        self.y += box_h + 10

    def add_screenshot_evidence(
        self,
        fig_num: str,
        title: str,
        clue: str,
        png_bytes: bytes | None,
        orig_filename: str = "poc.png",
    ) -> None:
        if not png_bytes:
            self.add_screenshot_placeholder(fig_num, title, clue)
            return
        try:
            img_surf = cairo.ImageSurface.create_from_png(io.BytesIO(png_bytes))
            iw, ih = img_surf.get_width(), img_surf.get_height()
            if iw <= 0 or ih <= 0:
                self.add_screenshot_placeholder(fig_num, title, clue)
                return
        except Exception:
            self.add_screenshot_placeholder(fig_num, title, clue)
            return

        pad_x, pad_y = 12.0, 10.0
        inner_w = self.CONTENT_W - 2 * pad_x
        max_img_h = 225.0
        scale = min(inner_w / float(iw), max_img_h / float(ih), 1.0)
        draw_w = iw * scale
        draw_h = ih * scale

        l_title, h_title = self._make_layout(f"{fig_num}: {title}", "Sans Bold 9.2", inner_w, "center")
        l_clue, h_clue = self._make_layout(
            f"BUKTI VISUAL TERLAMPIR ({orig_filename}): {clue}",
            "Sans Italic 8.0",
            inner_w,
            "left",
        )
        box_h = pad_y * 2 + h_title + 8 + draw_h + 8 + h_clue
        self.ensure_space(box_h + 10)

        self.cr.set_source_rgb(*hex_to_rgb("F8FAFC"))
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.fill()

        self.cr.set_source_rgb(*hex_to_rgb("3B82F6"))
        self.cr.set_line_width(1.0)
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.stroke()

        cur_y = self.y + pad_y
        self.cr.set_source_rgb(*hex_to_rgb("0F172A"))
        self.cr.move_to(self.MARGIN_X + pad_x, cur_y)
        PangoCairo.show_layout(self.cr, l_title)
        cur_y += h_title + 8

        img_x = self.MARGIN_X + (self.CONTENT_W - draw_w) / 2.0
        self.cr.save()
        self.cr.translate(img_x, cur_y)
        self.cr.scale(scale, scale)
        self.cr.set_source_surface(img_surf, 0, 0)
        self.cr.paint()
        self.cr.restore()

        self.cr.set_source_rgb(*hex_to_rgb("CBD5E1"))
        self.cr.set_line_width(0.6)
        self.cr.rectangle(img_x, cur_y, draw_w, draw_h)
        self.cr.stroke()

        cur_y += draw_h + 8
        self.cr.set_source_rgb(*hex_to_rgb("475569"))
        self.cr.move_to(self.MARGIN_X + pad_x, cur_y)
        PangoCairo.show_layout(self.cr, l_clue)
        self.y += box_h + 10

    def add_cover_logo(self, png_bytes: bytes | None) -> None:
        if not png_bytes:
            return
        try:
            img_surf = cairo.ImageSurface.create_from_png(io.BytesIO(png_bytes))
            iw, ih = img_surf.get_width(), img_surf.get_height()
            if iw <= 0 or ih <= 0:
                return
        except Exception:
            return
        scale = min(130.0 / float(iw), 80.0 / float(ih), 1.0)
        draw_w, draw_h = iw * scale, ih * scale
        self.ensure_space(draw_h + 14)
        img_x = (self.PAGE_W - draw_w) / 2.0
        self.cr.save()
        self.cr.translate(img_x, self.y)
        self.cr.scale(scale, scale)
        self.cr.set_source_surface(img_surf, 0, 0)
        self.cr.paint()
        self.cr.restore()
        self.y += draw_h + 12

    def add_severity_bar(self, sev_counts: dict[str, int], score: int, grade: str) -> None:
        box_h = 46.0
        self.ensure_space(box_h + 10)
        self.cr.set_source_rgb(*hex_to_rgb("F8FAFC"))
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.fill()
        self.cr.set_source_rgb(*hex_to_rgb("CBD5E1"))
        self.cr.set_line_width(0.8)
        self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, box_h)
        self.cr.stroke()

        lbl_layout, _ = self._make_layout(
            f"SECURITY POSTURE SCORE: {score}/100 (GRADE {grade})",
            "Sans Bold 9.0",
            self.CONTENT_W - 20,
            "left",
        )
        self.cr.set_source_rgb(*hex_to_rgb("0F172A"))
        self.cr.move_to(self.MARGIN_X + 10, self.y + 7)
        PangoCairo.show_layout(self.cr, lbl_layout)

        bar_x = self.MARGIN_X + 10
        bar_y = self.y + 26
        bar_w = self.CONTENT_W - 20
        bar_h = 11.0
        total = sum(sev_counts.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
        if total == 0:
            self.cr.set_source_rgb(*hex_to_rgb("10B981"))
            self.cr.rectangle(bar_x, bar_y, bar_w, bar_h)
            self.cr.fill()
        else:
            palette = [
                ("CRITICAL", "EF4444"),
                ("HIGH", "F97316"),
                ("MEDIUM", "F59E0B"),
                ("LOW", "3B82F6"),
                ("INFO", "64748B"),
            ]
            cur_x = bar_x
            for sev, col in palette:
                cnt = sev_counts.get(sev, 0)
                if cnt <= 0:
                    continue
                seg_w = (cnt / total) * bar_w
                self.cr.set_source_rgb(*hex_to_rgb(col))
                self.cr.rectangle(cur_x, bar_y, seg_w, bar_h)
                self.cr.fill()
                cur_x += seg_w
        self.y += box_h + 10

    def add_table(self, headers: list[str], rows: list[list[str]], col_ratios: list[float] | None = None) -> None:
        n_cols = len(headers)
        if not col_ratios:
            col_widths = [self.CONTENT_W / n_cols] * n_cols
        else:
            tot = sum(col_ratios)
            col_widths = [(r / tot) * self.CONTENT_W for r in col_ratios]

        pad_x, pad_y = 6.0, 5.0

        def measure_row(cells: list[str], font: str) -> tuple[list[Pango.Layout], float]:
            layouts = []
            max_h = 0.0
            for txt, cw in zip(cells, col_widths):
                lay, h = self._make_layout(clamp_cell(txt), font, max(20.0, cw - 2 * pad_x))
                layouts.append(lay)
                if h > max_h:
                    max_h = h
            return layouts, max_h + 2 * pad_y

        def draw_header() -> None:
            h_layouts, hdr_h = measure_row(headers, "Sans Bold 8.8")
            self.ensure_space(hdr_h + 24)
            x = self.MARGIN_X
            self.cr.set_source_rgb(*hex_to_rgb("0F172A"))
            self.cr.rectangle(x, self.y, self.CONTENT_W, hdr_h)
            self.cr.fill()
            self.cr.set_source_rgb(1, 1, 1)
            for lay, cw in zip(h_layouts, col_widths):
                self.cr.move_to(x + pad_x, self.y + pad_y)
                PangoCairo.show_layout(self.cr, lay)
                x += cw
            self.y += hdr_h

        draw_header()

        for r_idx, row in enumerate(rows):
            r_layouts, row_h = measure_row([str(c) for c in row], "Sans 8.3")
            if self.y + row_h > self.PAGE_H - self.MARGIN_BOTTOM:
                self.new_page()
                draw_header()

            bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
            self.cr.set_source_rgb(*hex_to_rgb(bg))
            self.cr.rectangle(self.MARGIN_X, self.y, self.CONTENT_W, row_h)
            self.cr.fill()

            x = self.MARGIN_X
            self.cr.set_source_rgb(*hex_to_rgb("334155"))
            for lay, cw in zip(r_layouts, col_widths):
                self.cr.move_to(x + pad_x, self.y + pad_y)
                PangoCairo.show_layout(self.cr, lay)
                self.cr.set_source_rgb(*hex_to_rgb("E2E8F0"))
                self.cr.set_line_width(0.5)
                self.cr.rectangle(x, self.y, cw, row_h)
                self.cr.stroke()
                self.cr.set_source_rgb(*hex_to_rgb("334155"))
                x += cw
            self.y += row_h

        self.y += 10

    def finish(self) -> None:
        self._draw_diagonal_watermark()
        self.surface.finish()


# ==============================================================================
# REPORT DOCUMENT BUILDER (BOTH DOCX AND PDF FROM ONE UNIFIED STRUCTURE)
# ==============================================================================

def _pair_poc_images(scan: TargetScanResult, poc_slots_count: int) -> list[Any]:
    """Pair uploaded PoCImage artifacts to numbered PoC slots (1-based)."""
    slots: list[Any] = [None] * poc_slots_count
    unassigned = []
    for img in getattr(scan, "poc_images", []) or []:
        idx = getattr(img, "finding_index", None)
        if isinstance(idx, int) and 1 <= idx <= poc_slots_count and slots[idx - 1] is None:
            slots[idx - 1] = img
        else:
            unassigned.append(img)
    for img in unassigned:
        placed = False
        for i in range(len(slots)):
            if slots[i] is None:
                slots[i] = img
                placed = True
                break
        if not placed:
            slots.append(img)
    return slots


def _build_elements_for_target(
    scan: TargetScanResult,
    auditor_name: str,
    report_date: str,
    logo_image: Any | None = None,
) -> list[dict[str, Any]]:
    elems: list[dict[str, Any]] = []
    risk_lvl, risk_type, risk_desc = scan.overall_risk()
    score, grade = scan.posture_score()

    if logo_image is not None:
        elems.append({"type": "cover_logo", "image": logo_image})
    elems.append({"type": "ascii_seal", "text": ASCII_WATERMARK_SEAL})
    elems.append({"type": "p", "text": "LAPORAN RESMI AUDIT KEAMANAN SISTEM INFORMASI", "bold": True, "size": 20, "size_pt": 9.5, "color": "64748B", "align": "center", "sb": 120, "sa": 60})
    elems.append({"type": "p", "text": "VULNERABILITY ASSESSMENT (VA) & PENILAIAN RISIKO KEAMANAN APLIKASI WEB", "bold": True, "size": 32, "size_pt": 14.5, "color": "0F172A", "align": "center", "sb": 60, "sa": 100})
    elems.append({"type": "p", "text": f"TARGET SISTEM: {scan.target.upper()}", "bold": True, "size": 24, "size_pt": 11.5, "color": "1E3A8A", "align": "center", "sb": 0, "sa": 70})
    elems.append({"type": "p", "text": f"INSTANSI TERKAIT: {scan.instansi.upper()}", "bold": True, "size": 20, "size_pt": 10.0, "color": "334155", "align": "center", "sb": 0, "sa": 160})

    elems.append({
        "type": "callout",
        "title": "KLASIFIKASI DOKUMEN: SANGAT RAHASIA / RESTRICTED",
        "text": "Laporan ini berisi rincian kerentanan keamanan teknis, temuan sensitif, dan analisis risiko sistem informasi berdasarkan hasil pemindaian keamanan sistem. Dilarang menggandakan atau menyebarluaskan dokumen ini kepada pihak ketiga tanpa izin resmi.",
        "kind": "danger",
    })
    elems.append({"type": "p", "text": "", "sa": 100})

    stats = scan.raw_stats
    asset_summary = (
        f"{stats.get('subdomains', 0)} Subdomain, {stats.get('active_hosts', 0)} Host Aktif, "
        f"{stats.get('params', 0)} URL Berparameter, {stats.get('js_files', 0)} Berkas JS"
    )
    if stats.get("open_ports"):
        asset_summary += f", {stats.get('open_ports')} Port Terbuka"
    tech_str = ", ".join(getattr(scan, "tech_stack", [])[:8]) or "Terdeteksi Umum (Web/HTTP)"
    meta_rows = [
        ["Nama Target / Domain", scan.target],
        ["Nama Instansi Pemilik", scan.instansi],
        ["Nama Sistem / Aplikasi", scan.app_name],
        ["Teknologi Terdeteksi", tech_str],
        ["Cakupan Aset Terdeteksi", asset_summary],
        ["Berkas Scan Diproses", f"{len(scan.files_processed)} berkas artefak pemindaian"],
        ["Tanggal Pelaksanaan", report_date],
        ["Standar Metodologi", "OWASP Top 10:2021, NIST SP 800-115, PTES, Recon, DAST & Nuclei"],
        ["Skor Postur & Status", f"Skor {score}/100 (Grade {grade}) — {len(scan.findings)} Temuan ({risk_lvl.split()[0]})"],
    ]
    elems.append({"type": "table", "headers": ["Parameter Dokumen", "Keterangan Audit Keamanan"], "rows": meta_rows, "widths": [3200, 6300]})
    elems.append({"type": "page_break"})

    # Daftar Isi (Table of Contents)
    elems.append({"type": "h1", "text": "DAFTAR ISI & STRUKTUR LAPORAN"})
    toc_rows = [
        ["1.", "Ringkasan Eksekutif (Executive Summary) & Skor Postur", "Analisis Strategis & Peringkat Risiko"],
        ["2.", "Ruang Lingkup & Metodologi Pengujian", "Cakupan Aset & Toolchain Pengujian"],
        ["3.", f"Detail Temuan Kerentanan & Pemetaan OWASP Top 10:2021", f"{len(scan.findings)} Temuan Teridentifikasi"],
        ["4.", "Bukti Dokumentasi & Proof of Concept (PoC)", "Lampiran Bukti Visual & Petunjuk"],
        ["5.", "Rekomendasi Mitigasi, SLA & Lembar Pengesahan", "Rencana Aksi P0–P3 & Sign-off"],
    ]
    elems.append({"type": "table", "headers": ["Bab", "Judul Bagian Dokumen", "Cakupan"], "rows": toc_rows, "widths": [900, 5000, 3600]})
    elems.append({"type": "p", "text": "", "sa": 140})

    # 1. Executive Summary
    elems.append({"type": "h1", "text": "1. RINGKASAN EKSEKUTIF (EXECUTIVE SUMMARY)"})
    elems.append({
        "type": "p",
        "text": (
            f"Berdasarkan mandat pengujian keamanan siber (Vulnerability Assessment), telah dilakukan analisis mendalam terhadap "
            f"artefak hasil pemindaian keamanan otomatis pada domain {scan.target} milik {scan.instansi}. "
            f"Pengujian mencakup enumerasi subdomain, pemetaan endpoint aktif, analisis aset JavaScript & kebocoran kredensial, "
            f"serta pemindaian kerentanan berbasis Nuclei/Nmap/Burp/ZAP/SARIF."
        ),
    })
    if getattr(scan, "ai_summary", ""):
        ai_tag = getattr(scan, "ai_provider", "LLM")
        elems.append({
            "type": "callout",
            "title": f"ANALISIS EKSEKUTIF TERENRICH AI ({ai_tag.upper()})",
            "text": scan.ai_summary,
            "kind": "info",
        })
    elems.append({"type": "callout", "title": f"TINGKAT RISIKO KESELURUHAN (OVERALL RISK RATING): {risk_lvl}", "text": risk_desc, "kind": risk_type})

    sev_counts = {s: 0 for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}
    for f in scan.findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    elems.append({"type": "severity_bar", "sev_counts": sev_counts, "score": score, "grade": grade})
    elems.append({"type": "p", "text": "", "sa": 60})

    sum_rows = [
        ["Temuan Kritis (CRITICAL)", f"{sev_counts['CRITICAL']} Temuan", "CRITICAL", "Darurat — Perbaikan Segera (1x24 Jam)" if sev_counts["CRITICAL"] else "Nihil"],
        ["Temuan Tinggi (HIGH)", f"{sev_counts['HIGH']} Temuan", "HIGH", "Prioritas Tinggi (2x24 Jam)" if sev_counts["HIGH"] else "Nihil"],
        ["Temuan Menengah (MEDIUM)", f"{sev_counts['MEDIUM']} Temuan", "MEDIUM", "Jadwalkan Remediasi (1 Minggu)" if sev_counts["MEDIUM"] else "Nihil"],
        ["Temuan Rendah / Info (LOW/INFO)", f"{sev_counts['LOW'] + sev_counts['INFO']} Temuan", "LOW / INFO", "Hardening & Verifikasi Berkala" if (sev_counts["LOW"] + sev_counts["INFO"]) else "Nihil"],
        ["Permukaan Serangan Terpetakan", f"{stats.get('sens_200', 0)} Path 200 | {stats.get('secrets', 0)} Secrets | {stats.get('nuclei_hits', 0)} Nuclei", "AUDIT DATA", "Terdokumentasi Lengkap"],
    ]
    elems.append({"type": "table", "headers": ["Kategori Evaluasi", "Jumlah", "Tingkat Keparahan", "Status Penanganan"], "rows": sum_rows, "widths": [3200, 2100, 1700, 2500]})
    elems.append({"type": "p", "text": "", "sa": 160})

    # 2. Scope & Methodology
    elems.append({"type": "h1", "text": "2. RUANG LINGKUP & METODOLOGI PENGUJIAN"})
    elems.append({
        "type": "p",
        "text": "Pengujian dilakukan menggunakan rangkaian pemindaian keamanan otomatis multi-fase yang mengintegrasikan reconnaissance, DAST, dan analisis kerentanan terstruktur:",
    })
    scope_rows = [
        ["Subdomain & Host Probing", f"{stats.get('subdomains', 0)} subdomain, {stats.get('active_hosts', 0)} host aktif", "Subfinder, Assetfinder, Httpx"],
        ["Crawling & Parameter Discovery", f"{stats.get('urls_crawled', 0)} URL crawled, {stats.get('params', 0)} URL berparameter", "Katana, GAU, Waybackurls"],
        ["Pemindaian Kerentanan (DAST/CVE)", f"{stats.get('nuclei_hits', 0)} deteksi Nuclei + DAST", "Nuclei, Burp Suite, OWASP ZAP, SQLMap/Dalfox"],
        ["Analisis Rahasia & JavaScript", f"{stats.get('js_files', 0)} berkas JS, {stats.get('secrets', 0)} temuan secret", "SecretFinder (sec_finder.txt & js-saved/)"],
        ["Enumerasi Path, Port & TLS", f"{stats.get('sens_200', 0)} HTTP 200, {stats.get('sens_403', 0)} HTTP 403, {stats.get('open_ports', 0)} Port", "FFUF, Nmap XML, TestSSL, SARIF"],
    ]
    elems.append({"type": "table", "headers": ["Komponen Pengujian", "Cakupan Artefak Terdeteksi", "Alat & Metodologi"], "rows": scope_rows, "widths": [2600, 3900, 3000]})
    elems.append({"type": "p", "text": "", "sa": 160})

    # 3. Findings Detail
    elems.append({"type": "h1", "text": "3. DETAIL TEMUAN KERENTANAN & ANALISIS RISIKO"})
    if not scan.findings:
        elems.append({
            "type": "p",
            "text": "Tidak ditemukan kerentanan eksplisit pada artefak scan yang diunggah. Seluruh aset terpetakan telah dicatat pada bagian ruang lingkup untuk pemantauan berkelanjutan.",
        })
    else:
        for idx, f in enumerate(scan.findings, 1):
            elems.append({"type": "h2", "text": f"3.{idx} [{f.severity}] {f.title}"})
            f_rows = [
                ["Pemetaan OWASP Top 10:2021", getattr(f, "owasp", "") or "A05:2021 - Security Misconfiguration"],
                ["Klasifikasi CWE / CVE", f.cwe],
                ["Tingkat Keparahan / Nilai CVSS", f.cvss],
                ["Lokasi / Endpoint Terdampak", f.loc],
                ["Sumber Artefak Scan", f.source_file or "-"],
                ["Deskripsi Kerentanan", f.desc],
                ["Bukti Teknis Hasil Scan", f.evidence or "-"],
                ["Dampak Bisnis & Operasional", f.impact],
                ["Rekomendasi Remediasi Teknis", f.mitigation],
            ]
            elems.append({"type": "table", "headers": ["Parameter Analisis", "Rincian Teknis Temuan"], "rows": f_rows, "widths": [2800, 6700]})
            elems.append({"type": "p", "text": "", "sa": 130})

    # 4. PoC Documentation (Embedded Screenshots or Clue Placeholders)
    elems.append({"type": "h1", "text": "4. BUKTI DOKUMENTASI & PROOF OF CONCEPT (POC)"})
    has_pocs = bool(getattr(scan, "poc_images", []))
    elems.append({
        "type": "p",
        "text": (
            "Bagian ini memuat bukti visual (Proof of Concept) berstandar laporan audit formal. Tangkapan layar bukti yang diunggah telah ditanamkan langsung pada kotak di bawah ini:"
            if has_pocs
            else "Bagian ini memuat kotak bukti visual (Proof of Concept) berstandar laporan audit formal. Anda dapat menempelkan tangkapan layar (screenshot) verifikasi langsung ke dalam kotak yang telah disiapkan sesuai petunjuk pada masing-masing gambar:"
        ),
    })
    elems.append({"type": "p", "text": "", "sa": 90})

    base_slots = max(len(scan.findings[:4]), 1)
    paired_pocs = _pair_poc_images(scan, base_slots)
    total_slots = max(base_slots, len(paired_pocs))
    for idx in range(total_slots):
        poc_img = paired_pocs[idx] if idx < len(paired_pocs) else None
        if idx < len(scan.findings):
            f = scan.findings[idx]
            fig_title = f"Bukti PoC — {f.title[:85]}"
            fig_clue = f.poc_clue or f"Tempelkan screenshot hasil verifikasi temuan pada {f.loc}."
        elif poc_img:
            fig_title = poc_img.caption or f"Lampiran Bukti Tambahan ({poc_img.filename})"
            fig_clue = f"Screenshot verifikasi tambahan pada target {scan.target}."
        else:
            fig_title = f"Bukti Pemetaan Aset & Status Layanan Aktif ({scan.target})"
            fig_clue = f"Tempelkan screenshot ringkasan terminal hasil scan dan status HTTP layanan aktif pada {scan.target}."

        if poc_img is not None:
            elems.append({
                "type": "poc_image",
                "fig": f"Gambar 4.{idx + 1}",
                "title": fig_title,
                "clue": fig_clue,
                "image": poc_img,
            })
        else:
            elems.append({
                "type": "placeholder",
                "fig": f"Gambar 4.{idx + 1}",
                "title": fig_title,
                "clue": fig_clue,
            })
        elems.append({"type": "p", "text": "", "sa": 110})

    # 5. Mitigation & Action Plan
    elems.append({"type": "h1", "text": "5. REKOMENDASI MITIGASI & RENCANA AKSI"})
    elems.append({
        "type": "p",
        "text": "Untuk mengamankan sistem informasi instansi serta menutup celah yang teridentifikasi selama pengujian, direkomendasikan rencana tindak lanjut terprioritas berikut:",
    })
    if getattr(scan, "ai_recommendations", []):
        rec_lines = "\n".join(f"- {r}" for r in scan.ai_recommendations)
        elems.append({
            "type": "callout",
            "title": "REKOMENDASI SPESIFIK TEKNOLOGI (AI ADVISOR)",
            "text": rec_lines,
            "kind": "info",
        })
        elems.append({"type": "p", "text": "", "sa": 60})
    action_rows = [
        ["DARURAT (P0)", "Tangani seluruh temuan CRITICAL (CVE kritis, SQLi/RCE, file backup/config .env/.sql terbuka, dan subdomain takeover)", "1 x 24 Jam", "Tim DevOps & Sysadmin"],
        ["TINGGI (P1)", "Cabut & rotasi seluruh API Key/Token/Password yang terdeteksi pada SecretFinder dan berkas JS publik", "2 x 24 Jam", "Lead Programmer & SecOps"],
        ["TINGGI (P1)", "Batasi akses panel administrasi & endpoint diagnostik (200_sens) menggunakan VPN / IP Allowlist & MFA", "2 x 24 Jam", "Network Security Engineer"],
        ["SEDANG (P2)", "Terapkan validasi input ketat, Prepared Statements, dan Output Encoding pada seluruh endpoint berparameter (param.txt)", "1 - 2 Minggu", "Backend Engineering Team"],
        ["SEDANG (P2)", "Aktifkan HTTP Security Headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) & perkuat TLS", "1 Minggu", "Web Server Administrator"],
        ["BERKALA (P3)", "Pasang Web Application Firewall (WAF) dan lakukan pemindaian ulang pasca-remediasi", "Rutin Bulanan", "Tim CSIRT Instansi"],
    ]
    elems.append({"type": "table", "headers": ["Prioritas Tindakan", "Langkah Mitigasi Teknis", "Target Waktu (SLA)", "Penanggung Jawab"], "rows": action_rows, "widths": [1800, 4200, 1600, 1900]})
    elems.append({"type": "p", "text": "", "sa": 80})

    # Sign-off + Final ASCII Forensic Seal (keep together on same page)
    elems.append({"type": "ensure_space", "pts": 350})
    elems.append({"type": "h2", "text": "PENGESAHAN DOKUMEN AUDIT KEAMANAN"})
    elems.append({"type": "p", "text": "Dokumen laporan hasil Vulnerability Assessment ini disusun secara profesional berdasarkan analisis artefak pemindaian keamanan terverifikasi."})
    elems.append({"type": "p", "text": "", "sa": 20})

    sign_rows = [[
        f"{auditor_name}\n\n____________________\nTanggal: {report_date}",
        f"Lead Cyber Security & QA/QC\n\n____________________\nTanggal: {report_date}",
        f"Kepala Bidang TIK / Pengelola TI\n{scan.instansi}\n\n____________________\nTanggal: ____________",
    ]]
    elems.append({"type": "table", "headers": ["Disiapkan Oleh (Auditor)", "Diverifikasi Oleh (Lead QA/QC)", "Diterima Oleh (Instansi Terkait)"], "rows": sign_rows, "widths": [3166, 3166, 3168]})
    elems.append({"type": "p", "text": "", "sa": 10})
    elems.append({"type": "ascii_seal", "text": ASCII_WATERMARK_SEAL})
    return elems


def _render_pdf_pass(elems: list[dict[str, Any]], pdf: PDFRenderer) -> None:
    for el in elems:
        t = el["type"]
        if t == "p":
            pdf.add_p(
                el["text"],
                bold=el.get("bold", False),
                italic=el.get("italic", False),
                size_pt=el.get("size_pt", 9.8),
                color=el.get("color", "333333"),
                align=el.get("align", "left"),
                space_before=el.get("sb", 0) / 20.0,
                space_after=el.get("sa", 120) / 20.0,
            )
        elif t == "h1":
            pdf.add_heading_1(el["text"])
        elif t == "h2":
            pdf.add_heading_2(el["text"])
        elif t == "callout":
            pdf.add_callout(el["title"], el["text"], el.get("kind", "info"))
        elif t == "ascii_seal":
            pdf.add_ascii_seal(el["text"])
        elif t == "ensure_space":
            pdf.ensure_space(float(el.get("pts", 120)))
        elif t == "page_break":
            pdf.new_page()
        elif t == "cover_logo":
            logo_img = el["image"]
            ext = logo_img.ext if logo_img.ext in {"png", "jpg"} else "png"
            pdf.add_cover_logo(_to_png_bytes(logo_img.data, ext))
        elif t == "severity_bar":
            pdf.add_severity_bar(el["sev_counts"], el["score"], el["grade"])
        elif t == "poc_image":
            poc_img = el["image"]
            ext = poc_img.ext if poc_img.ext in {"png", "jpg"} else "png"
            png_bytes = _to_png_bytes(poc_img.data, ext)
            pdf.add_screenshot_evidence(el["fig"], el["title"], el["clue"], png_bytes, poc_img.filename)
        elif t == "placeholder":
            pdf.add_screenshot_placeholder(el["fig"], el["title"], el["clue"])
        elif t == "table":
            widths = el.get("widths")
            pdf.add_table(el["headers"], el["rows"], [float(w) for w in widths] if widths else None)


def _render_elements(elems: list[dict[str, Any]], docx_path: str, pdf_path: str, doc_title: str) -> None:
    # Pass 1 (in-memory dry run) to compute exact total_pages for "Halaman X dari Y"
    dry_pdf = PDFRenderer(io.BytesIO(), footer_label="SANGAT RAHASIA / RESTRICTED — VA-GUARDIAN")
    _render_pdf_pass(elems, dry_pdf)
    total_pages = dry_pdf.page_num
    dry_pdf.finish()

    # Pass 2: render final PDF with total_pages and build DOCX XML
    body_xml: list[str] = []
    media_items: list[tuple[str, bytes, str]] = []
    pdf = PDFRenderer(pdf_path, footer_label="SANGAT RAHASIA / RESTRICTED — VA-GUARDIAN", total_pages=total_pages)
    _render_pdf_pass(elems, pdf)
    pdf.finish()

    for el in elems:
        t = el["type"]
        if t == "p":
            body_xml.append(
                make_p(
                    el["text"],
                    bold=el.get("bold", False),
                    italic=el.get("italic", False),
                    size=el.get("size", 22),
                    color=el.get("color", "333333"),
                    align=el.get("align", "left"),
                    space_before=el.get("sb", 0),
                    space_after=el.get("sa", 120),
                )
            )
        elif t == "h1":
            body_xml.append(make_heading_1(el["text"]))
        elif t == "h2":
            body_xml.append(make_heading_2(el["text"]))
        elif t == "callout":
            body_xml.append(make_callout(el["title"], el["text"], el.get("kind", "info")))
        elif t == "ascii_seal":
            body_xml.append(make_ascii_seal(el["text"]))
        elif t == "page_break":
            body_xml.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')
        elif t == "cover_logo":
            logo_img = el["image"]
            img_idx = len(media_items) + 1
            rel_id = f"rId{img_idx + 3}"
            ext = logo_img.ext if logo_img.ext in {"png", "jpg"} else "png"
            media_name = f"logo_{img_idx}.{ext}"
            media_items.append((media_name, logo_img.data, ext))
            body_xml.append(make_cover_logo(rel_id, logo_img.width, logo_img.height, doc_pr_id=img_idx + 100))
        elif t == "poc_image":
            poc_img = el["image"]
            img_idx = len(media_items) + 1
            rel_id = f"rId{img_idx + 3}"
            ext = poc_img.ext if poc_img.ext in {"png", "jpg"} else "png"
            media_name = f"poc_{img_idx}.{ext}"
            media_items.append((media_name, poc_img.data, ext))
            body_xml.append(
                make_screenshot_evidence(
                    el["fig"],
                    el["title"],
                    el["clue"],
                    rel_id=rel_id,
                    width_px=poc_img.width,
                    height_px=poc_img.height,
                    img_filename=poc_img.filename,
                    doc_pr_id=img_idx,
                )
            )
        elif t == "placeholder":
            body_xml.append(make_screenshot_placeholder(el["fig"], el["title"], el["clue"]))
        elif t == "table":
            widths = el.get("widths")
            body_xml.append(make_table(el["headers"], el["rows"], widths))

    save_docx(docx_path, body_xml, doc_title, media_items=media_items)


def generate_target_reports(
    scan: TargetScanResult,
    out_dir: str,
    index_num: int = 1,
    auditor_name: str = "Senior Security Auditor & AI Forensic Analyst",
    report_date: str | None = None,
    logo_image: Any | None = None,
) -> tuple[str, str]:
    """Generate both .docx and .pdf VA report for a single target."""
    if not report_date:
        report_date = format_indonesian_date()

    safe_target = safe_filename_slug(scan.target, max_len=80)
    base_name = f"{index_num:02d}_VA_Report_{safe_target}"
    docx_path = os.path.join(out_dir, f"{base_name}.docx")
    pdf_path = os.path.join(out_dir, f"{base_name}.pdf")

    elems = _build_elements_for_target(scan, auditor_name, report_date, logo_image=logo_image)
    _render_elements(elems, docx_path, pdf_path, f"VA Report - {scan.target}")
    return docx_path, pdf_path


def generate_master_summary_reports(
    scans: list[TargetScanResult],
    out_dir: str,
    report_date: str | None = None,
    auditor_name: str = "Senior Security Auditor & AI Forensic Analyst",
    logo_image: Any | None = None,
) -> tuple[str, str]:
    """Generate 00_MASTER_EXECUTIVE_SUMMARY_VA_REPORT.docx and .pdf for multi-target batches."""
    if not report_date:
        report_date = format_indonesian_date()

    tot_sevs = {s: 0 for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}
    owasp_counts: dict[str, int] = {}
    scores: list[int] = []
    for sc in scans:
        s_val, _ = sc.posture_score()
        scores.append(s_val)
        for f in sc.findings:
            tot_sevs[f.severity] = tot_sevs.get(f.severity, 0) + 1
            ow = getattr(f, "owasp", "") or "A05:2021 - Security Misconfiguration"
            owasp_counts[ow] = owasp_counts.get(ow, 0) + 1
    tot_findings = sum(tot_sevs.values())
    avg_score = round(sum(scores) / len(scores)) if scores else 100
    avg_grade = "A" if avg_score >= 90 else ("B" if avg_score >= 75 else ("C" if avg_score >= 60 else ("D" if avg_score >= 40 else "F")))

    elems: list[dict[str, Any]] = []
    if logo_image is not None:
        elems.append({"type": "cover_logo", "image": logo_image})
    elems.extend([
        {"type": "ascii_seal", "text": ASCII_WATERMARK_SEAL},
        {"type": "p", "text": "LAPORAN MASTER AUDIT KEAMANAN SIBER", "bold": True, "size": 20, "size_pt": 9.5, "color": "64748B", "align": "center", "sb": 120, "sa": 60},
        {"type": "p", "text": "MASTER EXECUTIVE SUMMARY: REKAPITULASI VULNERABILITY ASSESSMENT", "bold": True, "size": 32, "size_pt": 14.5, "color": "0F172A", "align": "center", "sb": 60, "sa": 90},
        {"type": "p", "text": f"AUDIT TERHADAP {len(scans)} TARGET DOMAIN / INSTANSI", "bold": True, "size": 24, "size_pt": 11.5, "color": "1E3A8A", "align": "center", "sb": 0, "sa": 160},
        {
            "type": "callout",
            "title": "KLASIFIKASI DOKUMEN: SANGAT RAHASIA / TOP SECRET (RESTRICTED)",
            "text": (
                f"Dokumen induk ini memuat rekapitulasi {tot_findings} temuan audit keamanan dari {len(scans)} target hasil pemindaian keamanan "
                f"per tanggal {report_date} (CRITICAL: {tot_sevs['CRITICAL']}, HIGH: {tot_sevs['HIGH']}, MEDIUM: {tot_sevs['MEDIUM']}, LOW/INFO: {tot_sevs['LOW'] + tot_sevs['INFO']}).\n"
                f"Rata-rata Skor Postur: {avg_score}/100 (Grade {avg_grade}) | Disusun oleh: {auditor_name}"
            ),
            "kind": "danger" if tot_sevs["CRITICAL"] or tot_sevs["HIGH"] else "info",
        },
        {"type": "severity_bar", "sev_counts": tot_sevs, "score": avg_score, "grade": avg_grade},
        {"type": "p", "text": "", "sa": 80},
    ])

    rows: list[list[str]] = []
    for idx, sc in enumerate(scans, 1):
        risk_lvl, _, _ = sc.overall_risk()
        sc_score, sc_grade = sc.posture_score()
        top_finding = sc.findings[0].title if sc.findings else "Pemetaan Aset (Tanpa Temuan Eksplisit)"
        top_sev = sc.findings[0].severity if sc.findings else "INFO"
        rows.append([
            str(idx),
            f"{sc.target}\n({sc.instansi})",
            f"{sc_score}/100 ({sc_grade})",
            f"{len(sc.findings)} ({risk_lvl.split()[0]})",
            f"[{top_sev}] {top_finding}",
        ])

    elems.append({
        "type": "table",
        "headers": ["No", "Domain / Instansi", "Posture Score", "Total Temuan", "Temuan Kunci / Prioritas"],
        "rows": rows,
        "widths": [600, 2600, 1400, 1500, 3400],
    })
    if owasp_counts:
        elems.append({"type": "p", "text": "", "sa": 80})
        elems.append({"type": "h1", "text": "1. DISTRIBUSI KATEGORI OWASP TOP 10:2021 AGREGAT"})
        ow_rows = [[k, f"{v} Temuan"] for k, v in sorted(owasp_counts.items(), key=lambda x: -x[1])]
        elems.append({"type": "table", "headers": ["Kategori OWASP Top 10:2021", "Jumlah Temuan"], "rows": ow_rows, "widths": [6800, 2700]})

    elems.append({"type": "p", "text": "", "sa": 120})
    elems.append({"type": "h1", "text": "2. BUKTI FORENSIK UTAMA (MASTER HIGHLIGHTS)"})
    elems.append({
        "type": "placeholder",
        "fig": "Gambar M.1",
        "title": f"Master Overview: Rekapitulasi Dashboard & Temuan Audit ({len(scans)} Target)",
        "clue": "Tempelkan screenshot ringkasan dashboard atau direktori hasil pemindaian yang mencakup seluruh target audit.",
    })
    elems.append({"type": "p", "text": "", "sa": 120})
    elems.append({"type": "ascii_seal", "text": ASCII_WATERMARK_SEAL})

    docx_path = os.path.join(out_dir, "00_MASTER_EXECUTIVE_SUMMARY_VA_REPORT.docx")
    pdf_path = os.path.join(out_dir, "00_MASTER_EXECUTIVE_SUMMARY_VA_REPORT.pdf")
    _render_elements(elems, docx_path, pdf_path, "Master Executive Summary VA Report")
    return docx_path, pdf_path


def generate_retest_comparison_reports(
    diff: dict[str, Any],
    out_dir: str,
    auditor_name: str = "Senior Security Auditor & AI Forensic Analyst",
    report_date: str | None = None,
) -> tuple[str, str]:
    """Generate Re-Test Verification Report (.DOCX & .PDF) comparing baseline vs head batches."""
    if not report_date:
        report_date = format_indonesian_date()
    base = diff["base"]
    head = diff["head"]
    summ = diff["summary"]
    delta = diff["score_delta"]
    delta_str = f"+{delta}" if delta > 0 else str(delta)

    elems: list[dict[str, Any]] = [
        {"type": "ascii_seal", "text": ASCII_WATERMARK_SEAL},
        {"type": "p", "text": "LAPORAN VERIFIKASI REMEDIASI (RE-TEST VA REPORT)", "bold": True, "size": 30, "size_pt": 14.0, "color": "0F172A", "align": "center", "sb": 120, "sa": 80},
        {"type": "p", "text": f"TARGET: {head.get('primary_target', '').upper()}", "bold": True, "size": 22, "size_pt": 11.0, "color": "1E3A8A", "align": "center", "sb": 0, "sa": 140},
        {
            "type": "callout",
            "title": f"RINGKASAN DELTA POSTUR KEAMANAN: {base.get('posture_score', 0)} → {head.get('posture_score', 0)} ({delta_str} Poin)",
            "text": (
                f"Baseline Batch: {base['batch_id']} ({summ['base_total']} temuan)\n"
                f"Re-Test Batch : {head['batch_id']} ({summ['head_total']} temuan)\n"
                f"Ditutup (Resolved): {summ['resolved_count']} | Persisten: {summ['persistent_count']} | Temuan Baru: {summ['new_count']}\n"
                f"Diverifikasi oleh: {auditor_name} | Tanggal: {report_date}"
            ),
            "kind": "success" if delta >= 0 and summ["new_count"] == 0 else "warning",
        },
        {"type": "p", "text": "", "sa": 100},
    ]

    for sec_title, items in [
        ("1. TEMUAN BERHASIL DITUTUP (RESOLVED)", diff["resolved_findings"]),
        ("2. TEMUAN BARU TERDETEKSI (NEW FINDINGS)", diff["new_findings"]),
        ("3. TEMUAN MASIH PERSISTEN (OPEN)", diff["persistent_findings"]),
    ]:
        elems.append({"type": "h1", "text": sec_title})
        if not items:
            elems.append({"type": "p", "text": "Tidak ada temuan dalam kategori ini."})
        else:
            rows = [[str(i + 1), f["severity"], f["title"], f["loc"], f.get("owasp") or "-"] for i, f in enumerate(items)]
            elems.append({"type": "table", "headers": ["No", "Severity", "Temuan", "Lokasi", "OWASP"], "rows": rows, "widths": [600, 1200, 3200, 2600, 1900]})
        elems.append({"type": "p", "text": "", "sa": 100})

    elems.append({"type": "ascii_seal", "text": ASCII_WATERMARK_SEAL})
    b_slug = safe_filename_slug(base["batch_id"], 30)
    h_slug = safe_filename_slug(head["batch_id"], 30)
    docx_path = os.path.join(out_dir, f"RETEST_VA_{b_slug}_vs_{h_slug}.docx")
    pdf_path = os.path.join(out_dir, f"RETEST_VA_{b_slug}_vs_{h_slug}.pdf")
    _render_elements(elems, docx_path, pdf_path, "Re-Test Verification VA Report")
    return docx_path, pdf_path


def generate_interactive_html_report(
    scans: list[TargetScanResult],
    batch_id: str,
    auditor_name: str = "Senior Security Auditor",
    report_date: str | None = None,
) -> str:
    """Build a self-contained single-file offline interactive HTML report."""
    if not report_date:
        report_date = format_indonesian_date()

    cards_html = []
    for sc in scans:
        score, grade = sc.posture_score()
        risk_lvl, _, _ = sc.overall_risk()
        pocs_html = ""
        for idx, p in enumerate(getattr(sc, "poc_images", []) or [], 1):
            b64 = base64.b64encode(p.data).decode("ascii")
            mime = "image/jpeg" if p.ext == "jpg" else "image/png"
            pocs_html += f'<div class="poc-card"><h4>Gambar 4.{idx}: {html.escape(p.caption or p.filename)}</h4><img src="data:{mime};base64,{b64}" alt="PoC {idx}"></div>'

        rows_html = ""
        for i, f in enumerate(sc.findings, 1):
            blob = html.escape(f"{f.severity} {f.title} {f.cwe} {getattr(f, 'owasp', '')} {f.loc}".lower())
            rows_html += (
                f'<tr data-sev="{html.escape(f.severity)}" data-q="{blob}">'
                f"<td>{i}</td>"
                f'<td><span class="sev sev-{html.escape(f.severity)}">{html.escape(f.severity)}</span></td>'
                f"<td><strong>{html.escape(f.title)}</strong><div class='sub'>{html.escape(getattr(f, 'owasp', ''))} &bull; {html.escape(f.cwe)} &bull; CVSS: {html.escape(f.cvss)}</div></td>"
                f"<td style='word-break:break-all'>{html.escape(f.loc)}</td>"
                f"<td>{html.escape(f.mitigation)}</td></tr>"
            )
        cards_html.append(f"""
        <section class="card">
          <div class="hdr">
            <div><h2>{html.escape(sc.target)}</h2><p class="sub">{html.escape(sc.instansi)} &bull; {html.escape(risk_lvl)} &bull; Stack: {html.escape(', '.join(sc.tech_stack) or 'Web')}</p></div>
            <div class="score-pill">Posture Score: <strong>{score}/100 (Grade {grade})</strong></div>
          </div>
          <table><thead><tr><th>#</th><th>Severity</th><th>Temuan &amp; OWASP/CWE</th><th>Lokasi</th><th>Mitigasi</th></tr></thead><tbody>{rows_html}</tbody></table>
          {f'<div class="poc-grid">{pocs_html}</div>' if pocs_html else ''}
        </section>""")

    return f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>VA-GUARDIAN Interactive Report — {html.escape(batch_id)}</title>
<style>
  body{{background:#070d19;color:#f8fafc;font-family:Inter,system-ui,sans-serif;margin:0;padding:24px;line-height:1.5}}
  body.light{{background:#f1f5f9;color:#0f172a}} body.light .card{{background:#fff;border-color:#cbd5e1}} body.light th{{background:#e2e8f0;color:#0f172a}}
  .wrap{{max-width:1200px;margin:0 auto}} .top{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px}}
  .card{{background:#111827;border:1px solid #334155;border-radius:12px;padding:18px;margin-bottom:20px}}
  .hdr{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px}}
  .sub{{font-size:0.8rem;color:#94a3b8}} .score-pill{{background:#1e3a8a;color:#93c5fd;padding:6px 12px;border-radius:999px;font-size:0.84rem}}
  .controls{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}}
  button,input{{padding:7px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#f8fafc;cursor:pointer}}
  table{{width:100%;border-collapse:collapse;font-size:0.83rem}} th,td{{padding:9px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top}}
  th{{background:#0f172a;color:#94a3b8}}
  .sev{{padding:2px 8px;border-radius:4px;font-size:0.72rem;font-weight:700}}
  .sev-CRITICAL{{background:#7f1d1d;color:#fecaca}} .sev-HIGH{{background:#7c2d12;color:#fdba74}} .sev-MEDIUM{{background:#78350f;color:#fde68a}} .sev-LOW{{background:#1e3a8a;color:#bfdbfe}} .sev-INFO{{background:#334155;color:#cbd5e1}}
  .poc-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-top:14px}}
  .poc-card{{background:#0b1220;border:1px solid #334155;border-radius:8px;padding:10px}} .poc-card img{{max-width:100%;border-radius:6px}}
</style></head>
<body><div class="wrap">
  <div class="top">
    <div><h1>VA-GUARDIAN Interactive VA Report</h1><p class="sub">Batch: {html.escape(batch_id)} &bull; Auditor: {html.escape(auditor_name)} &bull; Tanggal: {html.escape(report_date)}</p></div>
    <button onclick="document.body.classList.toggle('light')">Toggle Dark/Light</button>
  </div>
  <div class="controls">
    <button onclick="filterRows('ALL')">Semua</button>
    <button onclick="filterRows('CRITICAL')">CRITICAL</button>
    <button onclick="filterRows('HIGH')">HIGH</button>
    <button onclick="filterRows('MEDIUM')">MEDIUM</button>
    <button onclick="filterRows('LOW')">LOW</button>
    <input id="qBox" placeholder="Cari temuan / OWASP / URL..." oninput="filterRows(curSev)">
  </div>
  {''.join(cards_html)}
</div>
<script>
let curSev='ALL';
function filterRows(sev){{curSev=sev;const q=(document.getElementById('qBox').value||'').toLowerCase();for(const tr of document.querySelectorAll('tbody tr')){{const okS=sev==='ALL'||tr.dataset.sev===sev;const okQ=!q||(tr.dataset.q||'').includes(q);tr.style.display=(okS&&okQ)?'':'none';}}}}
</script></body></html>"""
