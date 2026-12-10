"""Lightweight pure-Python PDF generator for the Microgrid Alert Report.

Generates a clean, multi-page PDF 1.4 document using standard built-in PDF
Type1 fonts (Helvetica and Helvetica-Bold) with zero external dependencies.
"""

from datetime import datetime, timezone
from typing import Any


def _ascii_safe(text: Any) -> str:
    """Normalize text to printable ASCII for standard PDF Type1 WinAnsi encoding."""
    raw = str(text if text is not None else "-")
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2022": "*",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
    for src, dst in replacements.items():
        raw = raw.replace(src, dst)
    return raw.encode("ascii", errors="replace").decode("ascii")


def _pdf_escape(text: str) -> str:
    """Escape special characters inside a PDF literal string."""
    return (
        _ascii_safe(text)
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _wrap_text(text: str, max_chars: int) -> list[str]:
    """Wrap text cleanly on word boundaries to fit a fixed character width."""
    cleaned = " ".join(_ascii_safe(text).split())
    if not cleaned:
        return ["-"]
    words = cleaned.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        while len(word) > max_chars:
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:max_chars])
            word = word[max_chars:]
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= max_chars:
            current = f"{current} {word}"
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def _format_ts(ts: str | None) -> str:
    if not ts:
        return "-"
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return str(ts)[:19]


class _SimplePdfBuilder:
    """Builds multi-page US-Letter (612x792 pt) PDF pages."""

    PAGE_W = 612
    PAGE_H = 792
    LEFT = 46
    RIGHT = 566
    TOP = 746
    BOTTOM = 52

    def __init__(self) -> None:
        self.pages: list[list[str]] = [[]]
        self.y = self.TOP

    def _cur(self) -> list[str]:
        return self.pages[-1]

    def new_page(self) -> None:
        self.pages.append([])
        self.y = self.TOP

    def ensure_space(self, needed_pts: float) -> None:
        if self.y - needed_pts < self.BOTTOM:
            self.new_page()

    def draw_text(self, x: float, y: float, text: str, font: str = "F1", size: int = 10, color: tuple[float, float, float] = (0.12, 0.16, 0.23)) -> None:
        r, g, b = color
        self._cur().append(
            f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} Td ({_pdf_escape(text)}) Tj ET"
        )

    def draw_line(self, x1: float, y1: float, x2: float, y2: float, width: float = 0.75, color: tuple[float, float, float] = (0.82, 0.85, 0.90)) -> None:
        r, g, b = color
        self._cur().append(
            f"{width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S"
        )

    def draw_rect_fill(self, x: float, y: float, w: float, h: float, color: tuple[float, float, float]) -> None:
        r, g, b = color
        self._cur().append(
            f"{r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f"
        )

    def add_heading(self, title: str, size: int = 16) -> None:
        self.ensure_space(size + 14)
        self.draw_text(self.LEFT, self.y, title, font="F2", size=size, color=(0.06, 0.09, 0.16))
        self.y -= size + 6

    def add_paragraph(self, text: str, size: int = 10, color: tuple[float, float, float] = (0.28, 0.33, 0.41)) -> None:
        for line in _wrap_text(text, 88):
            self.ensure_space(size + 5)
            self.draw_text(self.LEFT, self.y, line, font="F1", size=size, color=color)
            self.y -= size + 4

    def add_divider(self, gap_before: float = 4, gap_after: float = 12) -> None:
        self.y -= gap_before
        self.ensure_space(gap_after + 2)
        self.draw_line(self.LEFT, self.y, self.RIGHT, self.y)
        self.y -= gap_after

    def build_bytes(self) -> bytes:
        """Assemble PDF objects, xref table, and trailer."""
        # Add page footers before serializing
        total_pages = len(self.pages)
        for idx, ops in enumerate(self.pages, start=1):
            ops.append(
                f"BT /F1 8 Tf 0.450 0.500 0.580 rg {self.LEFT:.1f} 28.0 Td "
                f"(Microgrid Cyber-Physical Security - Alert Report | Page {idx} of {total_pages}) Tj ET"
            )

        objects: list[bytes] = []
        # 1: Catalog, 2: Pages, 3: Helvetica (F1), 4: Helvetica-Bold (F2)
        page_obj_ids = [5 + i * 2 for i in range(total_pages)]
        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {total_pages} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

        for idx, ops in enumerate(self.pages):
            page_id = 5 + idx * 2
            content_id = page_id + 1
            stream_bytes = "\n".join(ops).encode("ascii", errors="replace")
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W} {self.PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"\nendstream"
            )
            objects.append(page_dict)
            objects.append(content_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for obj_id, obj_body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(obj_body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def build_alert_report_pdf(
    *,
    summary: dict[str, Any],
    alerts: list[dict[str, Any]],
    attack_readings: list[dict[str, Any]],
    generated_by: str,
) -> bytes:
    """Create a clean PDF Alert Report summarizing detected attacks and security alerts."""
    pdf = _SimplePdfBuilder()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Header
    pdf.add_heading("Alert Report", size=20)
    pdf.add_paragraph(
        f"Microgrid Cyber-Physical Security Platform | Generated: {now_str} | Requested by: {generated_by}",
        size=9,
        color=(0.39, 0.45, 0.55),
    )
    pdf.add_divider(gap_before=2, gap_after=14)

    # Summary block
    r_stats = summary.get("reading_stats", {})
    a_stats = summary.get("alert_stats", {})
    pdf.add_heading("1. Security & Attack Summary", size=12)

    summary_rows = [
        ("Total Telemetry Readings", r_stats.get("total", 0), "Normal Verified Readings", r_stats.get("normal", 0)),
        ("Total Security Alerts", a_stats.get("total", 0), "Open (Unacknowledged)", a_stats.get("unacknowledged", 0)),
        ("FDI Validation Blocks", a_stats.get("fdi_events", 0), "SHA-256 Hash Failures", a_stats.get("hash_events", 0)),
        ("ML Anomalies Detected", a_stats.get("ml_events", 0), "Replay Attacks Blocked", a_stats.get("replay_events", 0)),
        ("Auth / RBAC Events", a_stats.get("auth_rbac_events", 0), "Critical Open Alerts", a_stats.get("critical_open", 0)),
    ]

    for lbl1, val1, lbl2, val2 in summary_rows:
        pdf.ensure_space(18)
        pdf.draw_rect_fill(pdf.LEFT, pdf.y - 4, 520, 16, (0.96, 0.97, 0.99))
        pdf.draw_text(pdf.LEFT + 8, pdf.y, f"{lbl1}:", font="F1", size=9)
        pdf.draw_text(pdf.LEFT + 170, pdf.y, str(val1), font="F2", size=9)
        pdf.draw_text(pdf.LEFT + 270, pdf.y, f"{lbl2}:", font="F1", size=9)
        pdf.draw_text(pdf.LEFT + 445, pdf.y, str(val2), font="F2", size=9)
        pdf.y -= 19

    pdf.add_divider(gap_before=4, gap_after=12)

    # Alert & Attack Events Table
    pdf.add_heading("2. Recorded Attack & Security Alerts", size=12)

    def _draw_alert_table_header() -> None:
        pdf.ensure_space(22)
        pdf.draw_rect_fill(pdf.LEFT, pdf.y - 4, 520, 16, (0.91, 0.94, 0.98))
        pdf.draw_text(pdf.LEFT + 4, pdf.y, "Timestamp", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 106, pdf.y, "Severity", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 162, pdf.y, "Event Type", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 276, pdf.y, "Status", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 324, pdf.y, "Description", font="F2", size=8)
        pdf.y -= 18

    if not alerts:
        pdf.add_paragraph("No attack or security alerts recorded yet.", size=9)
    else:
        _draw_alert_table_header()
        for item in alerts[:45]:
            desc_lines = _wrap_text(item.get("message", ""), 42)
            row_height = max(14, len(desc_lines) * 11 + 4)
            if pdf.y - row_height < pdf.BOTTOM:
                pdf.new_page()
                _draw_alert_table_header()

            sev = str(item.get("severity", "-"))
            sev_color = (0.75, 0.12, 0.12) if sev in ("CRITICAL", "HIGH") else (0.12, 0.16, 0.23)
            ack_text = "Ack" if item.get("acknowledged") else "Open"

            pdf.draw_text(pdf.LEFT + 4, pdf.y, _format_ts(item.get("timestamp")), font="F1", size=8)
            pdf.draw_text(pdf.LEFT + 106, pdf.y, sev, font="F2", size=8, color=sev_color)
            pdf.draw_text(pdf.LEFT + 162, pdf.y, str(item.get("event_type", "-"))[:21], font="F1", size=8)
            pdf.draw_text(pdf.LEFT + 276, pdf.y, ack_text, font="F1", size=8)
            for idx, line in enumerate(desc_lines):
                pdf.draw_text(pdf.LEFT + 324, pdf.y - (idx * 11), line, font="F1", size=8)

            pdf.y -= row_height
            pdf.draw_line(pdf.LEFT, pdf.y + 4, pdf.RIGHT, pdf.y + 4, width=0.4, color=(0.90, 0.92, 0.95))

    # Flagged Sensor Readings Table
    pdf.add_divider(gap_before=6, gap_after=12)
    pdf.add_heading("3. Flagged Attack Sensor Readings", size=12)

    if not attack_readings:
        pdf.add_paragraph("No flagged attack readings recorded in telemetry.", size=9)
    else:
        pdf.ensure_space(22)
        pdf.draw_rect_fill(pdf.LEFT, pdf.y - 4, 520, 16, (0.91, 0.94, 0.98))
        pdf.draw_text(pdf.LEFT + 4, pdf.y, "Timestamp", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 122, pdf.y, "Status", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 240, pdf.y, "Solar (kW)", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 320, pdf.y, "Battery (%)", font="F2", size=8)
        pdf.draw_text(pdf.LEFT + 405, pdf.y, "Load (kW)", font="F2", size=8)
        pdf.y -= 18

        for rd in attack_readings[:20]:
            pdf.ensure_space(16)
            solar = f"{rd['solar']:.2f}" if rd.get("solar") is not None else "-"
            bat = f"{rd['battery']:.1f}" if rd.get("battery") is not None else "-"
            load = f"{rd['load']:.2f}" if rd.get("load") is not None else "-"
            pdf.draw_text(pdf.LEFT + 4, pdf.y, _format_ts(rd.get("timestamp")), font="F1", size=8)
            pdf.draw_text(pdf.LEFT + 122, pdf.y, str(rd.get("status", "-")), font="F2", size=8, color=(0.75, 0.12, 0.12))
            pdf.draw_text(pdf.LEFT + 240, pdf.y, solar, font="F1", size=8)
            pdf.draw_text(pdf.LEFT + 320, pdf.y, bat, font="F1", size=8)
            pdf.draw_text(pdf.LEFT + 405, pdf.y, load, font="F1", size=8)
            pdf.y -= 15

    return pdf.build_bytes()
