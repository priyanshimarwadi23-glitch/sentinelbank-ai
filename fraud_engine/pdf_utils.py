"""Pure-Python printable PDF Bank Statement generator (PDF 1.4, zero third-party deps)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _pdf_escape(text: str) -> str:
    safe = (
        text.replace("₹", "Rs.")
        .replace("→", "->")
        .replace("•", "|")
        .encode("latin-1", "replace")
        .decode("latin-1")
    )
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_statement_pdf(
    user: dict[str, Any],
    transactions: list[dict[str, Any]],
    kpis: dict[str, Any],
) -> bytes:
    """Render an authentic PDF-1.4 bank statement with summary and transaction ledger."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    is_staff = user["role"] in {"admin", "super_admin"}
    title = "SENTINELBANK AI - SOC & FRAUD LEDGER STATEMENT" if is_staff else "SENTINELBANK AI - ACCOUNT STATEMENT"

    lines: list[tuple[str, int, bool]] = [
        (title, 13, True),
        (f"Generated: {now_str}   |   Portal Role: {user['role'].upper()}", 9, False),
        (f"Account Holder: {user['full_name']} ({user['account_number']})   |   Email: {user['email']}", 9, False),
    ]
    if not is_staff:
        lines.append(
            (
                f"Card: {user['masked_card']} ({user['card_status']})   |   "
                f"Available Balance: Rs.{user['balance']:,.0f}   |   "
                f"Credit Limit: Rs.{user['credit_limit']:,.0f}",
                9,
                False,
            )
        )
    lines.append(
        (
            f"Summary -> Total: {kpis.get('total_scanned', 0)}  |  Genuine: {kpis.get('genuine_count', 0)}  |  "
            f"Suspicious: {kpis.get('suspicious_count', 0)}  |  Fraud: {kpis.get('fraud_count', 0)}  |  "
            f"Protected: Rs.{kpis.get('protected_amount', 0):,.0f}",
            9,
            True,
        )
    )
    lines.append(("-" * 96, 8, False))
    lines.append(("ID         | Cardholder         | Amount (INR) | Location      | Verdict         | Status", 8, True))
    lines.append(("-" * 96, 8, False))

    if not transactions:
        lines.append(("No transactions recorded for this period.", 9, False))
    else:
        for t in transactions[:180]:
            tid = str(t.get("id", ""))[:10].ljust(10)
            holder = str(t.get("cardholder", ""))[:18].ljust(18)
            amt = f"Rs.{float(t.get('amount', 0)):,.0f}"[:12].rjust(12)
            loc = str(t.get("location", ""))[:13].ljust(13)
            verd = str(t.get("verdict", ""))[:15].ljust(15)
            status = str(t.get("alert_status", ""))[:22]
            lines.append((f"{tid} | {holder} | {amt} | {loc} | {verd} | {status}", 8, False))

    lines_per_page = 46
    pages_lines = [lines[i : i + lines_per_page] for i in range(0, len(lines), lines_per_page)] or [[]]

    # Build PDF objects: 1=Catalog, 2=Pages, 3=Courier, 4=Courier-Bold, then (Page, Content)*
    objects: list[bytes] = []
    page_obj_ids: list[int] = []

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")  # Placeholder for Pages object
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>")

    next_id = 5
    for page_idx, chunk in enumerate(pages_lines, start=1):
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)

        stream_cmds = ["BT"]
        y = 760
        for text, size, bold in chunk:
            font_ref = "/F2" if bold else "/F1"
            stream_cmds.append(f"{font_ref} {size} Tf")
            stream_cmds.append(f"1 0 0 1 36 {y} Tm ({_pdf_escape(text)}) Tj")
            y -= 15
        stream_cmds.append(f"/F1 8 Tf 1 0 0 1 36 28 Tm (SentinelBank AI Statement - Page {page_idx} of {len(pages_lines)}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", "replace")

        page_obj = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("ascii")
        content_obj = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        objects.append(page_obj)
        objects.append(content_obj)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(body)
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
