import json
import re
from xml.sax.saxutils import escape

from .rules import risk_score


def markdown_report(findings, scanned_resources, source_name, errors=None):
    errors = errors or []

    lines = [
        "# BreachMap AI Security Report",
        "",
        f"**Source:** {source_name}",
        f"**Resources inspected:** {scanned_resources}",
        f"**Heuristic risk score:** {risk_score(findings)}/100",
        "",
        "> Risk score is a prioritization heuristic, not a probability of compromise.",
        "",
        "## Findings",
        ""
    ]

    if not findings:
        lines.append(
            "No findings detected by the enabled rules. "
            "This is not proof of security."
        )

    for finding in findings:
        lines.extend([
            f"### [{finding.severity}] {finding.title}",
            f"- **Rule:** {finding.rule_id}",
            f"- **Resource:** `{finding.resource}`",
            f"- **Category:** {finding.category}",
            f"- **Evidence:** `{finding.evidence[:500]}`",
            f"- **Why it matters:** {finding.description}",
            f"- **Recommended fix:** {finding.remediation}",
            ""
        ])

    if errors:
        lines.extend(["## Scan Errors", ""])
        for error in errors:
            lines.append(f"- {error}")
        lines.append("")

    lines.extend([
        "## Limitations",
        "",
        "- Static IaC analysis does not evaluate every Terraform module, "
        "variable, provider default or runtime dependency.",
        "- Live AWS checks are read-only and limited to the services/rules "
        "implemented in this version.",
        "- Attack paths are heuristic relationships and require manual validation.",
        "- AI-generated explanations/fixes must be reviewed before use."
    ])

    return "\n".join(lines)


def write_pdf(markdown_text, output_path):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import (
            getSampleStyleSheet,
            ParagraphStyle
        )
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate,
            Paragraph,
            Spacer,
            Table,
            TableStyle,
            HRFlowable,
            KeepTogether
        )
    except ImportError as exc:
        raise RuntimeError(
            "reportlab is not installed. Install requirements.txt."
        ) from exc

    navy = colors.HexColor("#142B4A")
    blue = colors.HexColor("#176B87")
    light = colors.HexColor("#F1F5F9")
    border = colors.HexColor("#D9E2EC")
    muted = colors.HexColor("#64748B")
    dark = colors.HexColor("#263445")

    severity_colors = {
        "CRITICAL": colors.HexColor("#B42318"),
        "HIGH": colors.HexColor("#D97706"),
        "MEDIUM": colors.HexColor("#CA8A04"),
        "LOW": colors.HexColor("#15803D"),
        "INFO": blue
    }

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=17 * mm,
        bottomMargin=21 * mm,
        title="BreachMap AI Security Report",
        author="BreachMap AI"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="BMTitle",
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=30,
        textColor=navy,
        alignment=1,
        spaceAfter=7
    ))

    styles.add(ParagraphStyle(
        name="BMSubtitle",
        fontName="Helvetica",
        fontSize=8,
        leading=12,
        textColor=muted,
        alignment=1,
        spaceAfter=10
    ))

    styles.add(ParagraphStyle(
        name="BMSection",
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=19,
        textColor=navy,
        spaceBefore=15,
        spaceAfter=9
    ))

    styles.add(ParagraphStyle(
        name="BMHeading",
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=14,
        textColor=dark
    ))

    styles.add(ParagraphStyle(
        name="BMBody",
        fontName="Helvetica",
        fontSize=8.5,
        leading=13,
        textColor=dark,
        spaceAfter=5
    ))

    styles.add(ParagraphStyle(
        name="BMMuted",
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=muted
    ))

    styles.add(ParagraphStyle(
        name="BMEvidence",
        fontName="Courier",
        fontSize=7.5,
        leading=11,
        textColor=dark,
        wordWrap="CJK"
    ))

    styles.add(ParagraphStyle(
        name="BMBadge",
        fontName="Helvetica-Bold",
        fontSize=7,
        leading=10,
        textColor=colors.white,
        alignment=1
    ))

    readable_names = {
        "cidr_blocks": "CIDR Blocks",
        "from_port": "From Port",
        "to_port": "To Port",
        "protocol": "Protocol",
        "publicly_accessible": "Publicly Accessible",
        "storage_encrypted": "Storage Encrypted",
        "block_public_acls": "Block Public ACLs",
        "block_public_policy": "Block Public Policy",
        "ignore_public_acls": "Ignore Public ACLs",
        "restrict_public_buckets": "Restrict Public Buckets",
        "bucket": "Bucket",
        "acl": "ACL",
        "identifier": "Database Identifier"
    }

    def clean_evidence(value):
        if isinstance(value, dict):
            return {
                key: clean_evidence(item)
                for key, item in value.items()
                if key != "__is_block__"
            }

        if isinstance(value, list):
            return [clean_evidence(item) for item in value]

        return value

    def format_evidence(value):
        lines = []

        def add_items(item, prefix=""):
            if isinstance(item, dict):
                for key, child in item.items():
                    if key == "__is_block__":
                        continue

                    label = readable_names.get(
                        key,
                        key.replace("_", " ").title()
                    )

                    new_prefix = (
                        f"{prefix}.{label}" if prefix else label
                    )
                    add_items(child, new_prefix)

            elif isinstance(item, list):
                if not item:
                    lines.append(f"{prefix}: (empty)")
                    return

                if all(
                    not isinstance(x, (dict, list))
                    for x in item
                ):
                    formatted = ", ".join(str(x) for x in item)
                    lines.append(f"{prefix}: {formatted}")
                else:
                    for index, child in enumerate(item, start=1):
                        if isinstance(child, dict):
                            lines.append(f"Ingress Rule {index}")
                            add_items(child)
                        else:
                            lines.append(
                                f"{prefix} - Item {index}: {child}"
                            )

            else:
                lines.append(f"{prefix}: {item}")

        add_items(value)

        return lines or ["No evidence details available."]

    def footer(canvas, document):
        canvas.saveState()

        canvas.setStrokeColor(border)
        canvas.setLineWidth(0.6)
        canvas.line(
            17 * mm,
            16 * mm,
            A4[0] - 17 * mm,
            16 * mm
        )

        canvas.setFont("Helvetica-Bold", 7)
        canvas.setFillColor(muted)

        canvas.drawString(
            17 * mm,
            10 * mm,
            "BREACHMAP AI | CLOUD SECURITY ASSESSMENT"
        )

        canvas.drawRightString(
            A4[0] - 17 * mm,
            10 * mm,
            f"PAGE {document.page}"
        )

        canvas.restoreState()

    metadata = {}
    findings = []
    limitations = []
    scan_errors = []

    current = None
    section = ""

    for raw in markdown_text.splitlines():
        line = raw.strip()

        if not line:
            continue

        if line.startswith("# "):
            continue

        if line.startswith("## "):
            section = line[3:].strip().lower()
            current = None
            continue

        if line.startswith("### "):
            current = {
                "title": line[4:].strip(),
                "fields": []
            }
            findings.append(current)
            section = "findings"
            continue

        if section == "findings" and current and line.startswith("- "):
            current["fields"].append(line[2:].strip())
            continue

        if section == "limitations":
            limitations.append(line.lstrip("- ").strip())
            continue

        if section == "scan errors":
            scan_errors.append(line.lstrip("- ").strip())
            continue

        if line.startswith("**") and ":**" in line:
            key, value = line.split(":**", 1)
            key = key.replace("**", "").strip()
            metadata[key] = value.strip()

        elif line.startswith("> "):
            metadata["note"] = line[2:].strip()

    story = []

    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "BREACHMAP AI",
        styles["BMSubtitle"]
    ))
    story.append(Paragraph(
        "Security Assessment Report",
        styles["BMTitle"]
    ))
    story.append(Paragraph(
        "CLOUD SECURITY  •  RISK INTELLIGENCE  •  REMEDIATION",
        styles["BMSubtitle"]
    ))

    story.append(HRFlowable(
        width="100%",
        thickness=2,
        color=blue,
        spaceAfter=15
    ))

    score_match = re.search(
        r"(\d+)\s*/\s*100",
        metadata.get("Heuristic risk score", "0/100")
    )

    score = int(score_match.group(1)) if score_match else 0

    summary = Table(
        [[
            Paragraph(
                "<b>SOURCE</b><br/>"
                + escape(metadata.get("Source", "Unknown")),
                styles["BMBody"]
            ),
            Paragraph(
                "<b>RESOURCES INSPECTED</b><br/>"
                + escape(metadata.get("Resources inspected", "0")),
                styles["BMBody"]
            ),
            Paragraph(
                "<b>RISK SCORE</b><br/>"
                + f'<font color="#B42318"><b>{score}/100</b></font>',
                styles["BMBody"]
            )
        ]],
        colWidths=[58 * mm, 58 * mm, 58 * mm]
    )

    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), light),
        ("BOX", (0, 0), (-1, -1), 0.8, border),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, border),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12)
    ]))

    story.append(summary)

    if metadata.get("note"):
        story.append(Spacer(1, 8))
        story.append(Paragraph(
            escape(metadata["note"]),
            styles["BMMuted"]
        ))

    story.append(Paragraph(
        "Security Findings",
        styles["BMSection"]
    ))

    if not findings:
        story.append(Paragraph(
            "No findings detected by the enabled rules. "
            "This is not proof of security.",
            styles["BMBody"]
        ))

    for finding in findings:
        match = re.match(
            r"\[(.*?)\]\s*(.*)",
            finding["title"]
        )

        severity = match.group(1).upper() if match else "INFO"
        title = match.group(2) if match else finding["title"]
        badge_color = severity_colors.get(severity, blue)

        header = Table(
            [[
                Paragraph(
                    escape(severity),
                    styles["BMBadge"]
                ),
                Paragraph(
                    escape(title),
                    styles["BMHeading"]
                )
            ]],
            colWidths=[25 * mm, 149 * mm]
        )

        header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), badge_color),
            ("BACKGROUND", (1, 0), (1, 0), light),
            ("BOX", (0, 0), (-1, -1), 0.6, border),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9)
        ]))

        card_content = [header, Spacer(1, 7)]

        for field in finding["fields"]:
            field = field.replace("**", "").strip()

            if ":" not in field:
                card_content.append(Paragraph(
                    escape(field),
                    styles["BMBody"]
                ))
                continue

            key, value = field.split(":", 1)
            key = key.strip()
            value = value.strip()

            if key.lower() == "evidence":
                evidence = value.strip("`")

                try:
                    parsed = json.loads(evidence)
                    parsed = clean_evidence(parsed)
                    evidence_lines = format_evidence(parsed)
                except (ValueError, TypeError):
                    evidence_lines = [evidence]

                evidence_text = "<br/>".join(
                    escape(str(item))
                    for item in evidence_lines
                )

                evidence_box = Table(
                    [[
                        Paragraph(
                            "<b>EVIDENCE</b>",
                            styles["BMMuted"]
                        ),
                        Paragraph(
                            evidence_text,
                            styles["BMEvidence"]
                        )
                    ]],
                    colWidths=[25 * mm, 149 * mm]
                )

                evidence_box.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), light),
                    ("BOX", (0, 0), (-1, -1), 0.5, border),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7)
                ]))

                card_content.extend([
                    Spacer(1, 3),
                    evidence_box,
                    Spacer(1, 5)
                ])

            else:
                value = value.strip("`")

                card_content.append(Paragraph(
                    f"<b>{escape(key)}:</b> {escape(value)}",
                    styles["BMBody"]
                ))

        card = Table(
            [[card_content]],
            colWidths=[174 * mm]
        )

        card.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.white),
            ("BOX", (0, 0), (-1, -1), 0.7, border),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9)
        ]))

        story.append(KeepTogether([
            card,
            Spacer(1, 10)
        ]))

    if scan_errors:
        story.append(Paragraph(
            "Scan Errors",
            styles["BMSection"]
        ))

        for error in scan_errors:
            story.append(Paragraph(
                escape(error),
                styles["BMBody"]
            ))

    if limitations:
        story.append(Paragraph(
            "Assessment Limitations",
            styles["BMSection"]
        ))

        for item in limitations:
            story.append(Paragraph(
                "•  " + escape(item),
                styles["BMBody"]
            ))

    story.append(Spacer(1, 12))
    story.append(HRFlowable(
        width="100%",
        thickness=0.7,
        color=border
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "CONFIDENTIAL SECURITY ASSESSMENT",
        styles["BMSubtitle"]
    ))

    doc.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    return str(output_path)

    