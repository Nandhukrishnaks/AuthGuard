import os
import intelligence
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from datetime import datetime

RISK_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High":     colors.HexColor("#ea580c"),
    "Medium":   colors.HexColor("#d97706"),
    "Low":      colors.HexColor("#16a34a"),
    "Secure":   colors.HexColor("#0d9488"),
    "None":     colors.HexColor("#64748b"),
    "Info":     colors.HexColor("#3b82f6"),
}

SEV_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High":     colors.HexColor("#ea580c"),
    "Medium":   colors.HexColor("#d97706"),
    "Low":      colors.HexColor("#16a34a"),
    "None":     colors.HexColor("#10b981"),
    "Info":     colors.HexColor("#3b82f6"),
}

REPORTS_DIR = "reports"

def generate_report(username, scan_id, scan_data):
    """Render a PDF for this exact scan to a per-user, per-scan path so one
    user can never guess/download another user's report by filename."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    filename = os.path.join(REPORTS_DIR, f"{username}_{scan_id}.pdf")
    doc = SimpleDocTemplate(filename, pagesize=A4,
                            leftMargin=0.7*inch, rightMargin=0.7*inch,
                            topMargin=0.7*inch, bottomMargin=0.7*inch)
    styles = getSampleStyleSheet()
    elements = []

    # Header bar row
    header_data = [[
        Paragraph("<font color='#0ea5e9'><b>AuthGuard</b></font> Security Report", 
                  ParagraphStyle("H", fontName="Helvetica-Bold", fontSize=18, textColor=colors.HexColor("#0f172a"))),
        Paragraph(f"<font color='#64748b' size='9'>Generated {datetime.now().strftime('%d %b %Y %H:%M')}</font>",
                  ParagraphStyle("D", fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#64748b"), alignment=2))
    ]]
    ht = Table(header_data, colWidths=[4.5*inch, 2.5*inch])
    ht.setStyle(TableStyle([
        ("BACKGROUND", (0,0),(-1,-1), colors.HexColor("#f8fafc")),
        ("BOX",(0,0),(-1,-1),1,colors.HexColor("#e2e8f0")),
        ("LEFTPADDING",(0,0),(-1,-1),14),
        ("RIGHTPADDING",(0,0),(-1,-1),14),
        ("TOPPADDING",(0,0),(-1,-1),10),
        ("BOTTOMPADDING",(0,0),(-1,-1),10),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
    ]))
    elements.append(ht)
    elements.append(Spacer(1, 0.2*inch))

    # Risk score callout
    risk_tier = scan_data.get("risk_tier","Unknown")
    risk_score = scan_data.get("risk_score", 0)
    risk_col = RISK_COLORS.get(risk_tier, colors.grey)
    score_data = [[
        Paragraph(f"<b>Risk Score</b>", ParagraphStyle("RS", fontName="Helvetica-Bold", fontSize=10, textColor=colors.white)),
        Paragraph(f"<b>{risk_score}/100</b>", ParagraphStyle("RSV", fontName="Helvetica-Bold", fontSize=22, textColor=colors.white, alignment=1)),
        Paragraph(f"<b>{risk_tier}</b>", ParagraphStyle("RST", fontName="Helvetica-Bold", fontSize=14, textColor=colors.white, alignment=2)),
    ]]
    st = Table(score_data, colWidths=[2*inch, 2*inch, 3*inch])
    st.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,-1), risk_col),
        ("LEFTPADDING",(0,0),(-1,-1),14),
        ("RIGHTPADDING",(0,0),(-1,-1),14),
        ("TOPPADDING",(0,0),(-1,-1),12),
        ("BOTTOMPADDING",(0,0),(-1,-1),12),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("ROUNDEDCORNERS",(0,0),(-1,-1),6),
    ]))
    elements.append(st)
    elements.append(Spacer(1, 0.18*inch))

    # Scan info
    http = scan_data.get("http", {})
    info_rows = [
        ["Target URL", scan_data.get("url","—")],
        ["Username", username],
        ["Scan Date", datetime.now().strftime("%d-%m-%Y %H:%M:%S")],
        ["HTTP Status", str(http.get("status","—"))],
        ["Response Time", f"{http.get('response_time','—')} sec"],
        ["Server", http.get("server","—")],
        ["Final URL", str(http.get("final_url","—"))[:70]],
    ]
    info_t = Table([[Paragraph(f"<b>{r[0]}</b>", ParagraphStyle("L", fontName="Helvetica-Bold", fontSize=9, textColor=colors.HexColor("#374151"))),
                     Paragraph(str(r[1]), ParagraphStyle("V", fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#0f172a")))]
                    for r in info_rows], colWidths=[2*inch, 5*inch])
    info_t.setStyle(TableStyle([
        ("ROWBACKGROUNDS",(0,0),(-1,-1),[colors.HexColor("#f9fafb"), colors.white]),
        ("BOX",(0,0),(-1,-1),0.5,colors.HexColor("#e5e7eb")),
        ("LINEBEFORE",(0,0),(0,-1),3,colors.HexColor("#0ea5e9")),
        ("LEFTPADDING",(0,0),(-1,-1),10),
        ("RIGHTPADDING",(0,0),(-1,-1),10),
        ("TOPPADDING",(0,0),(-1,-1),6),
        ("BOTTOMPADDING",(0,0),(-1,-1),6),
    ]))
    elements.append(info_t)
    elements.append(Spacer(1, 0.18*inch))

    # Summary counts
    summary = scan_data.get("summary", {})
    sev_labels = ["Critical","High","Medium","Low"]
    sum_data = [[Paragraph(f"<b>{s}</b>", ParagraphStyle("SL", fontName="Helvetica-Bold", fontSize=10,
                            textColor=SEV_COLORS.get(s, colors.black), alignment=1)) for s in sev_labels],
                [Paragraph(f"<b>{summary.get(s,0)}</b>", ParagraphStyle("SV", fontName="Helvetica-Bold", fontSize=18,
                            textColor=SEV_COLORS.get(s, colors.black), alignment=1)) for s in sev_labels]]
    sum_t = Table(sum_data, colWidths=[1.75*inch]*4)
    sum_t.setStyle(TableStyle([
        ("BOX",(0,0),(-1,-1),0.5,colors.HexColor("#e5e7eb")),
        ("INNERGRID",(0,0),(-1,-1),0.5,colors.HexColor("#f1f5f9")),
        ("TOPPADDING",(0,0),(-1,-1),8),
        ("BOTTOMPADDING",(0,0),(-1,-1),8),
        ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#f8fafc")),
    ]))
    elements.append(sum_t)
    elements.append(Spacer(1, 0.2*inch))

    # Findings table
    elements.append(Paragraph("<b>Security Findings</b>", ParagraphStyle("FH", fontName="Helvetica-Bold", fontSize=12, textColor=colors.HexColor("#0f172a"), spaceAfter=6)))
    findings = scan_data.get("findings", [])
    if findings:
        cols = ["Test", "Result", "Severity", "Detail"]
        f_data = [[Paragraph(f"<b>{c}</b>", ParagraphStyle("TH", fontName="Helvetica-Bold", fontSize=8, textColor=colors.white)) for c in cols]]
        for f in sorted(findings, key=lambda x: ["Critical","High","Medium","Low","None","Info"].index(x.get("severity","Info")) if x.get("severity","Info") in ["Critical","High","Medium","Low","None","Info"] else 99):
            sev = f.get("severity","Info")
            sev_col = SEV_COLORS.get(sev, colors.grey)
            f_data.append([
                Paragraph(f.get("test",""), ParagraphStyle("FT", fontName="Helvetica", fontSize=8, textColor=colors.HexColor("#1e293b"))),
                Paragraph(f.get("result",""), ParagraphStyle("FR", fontName="Helvetica-Bold", fontSize=8, textColor=colors.HexColor("#0f172a"))),
                Paragraph(f"<b>{sev}</b>", ParagraphStyle("FS", fontName="Helvetica-Bold", fontSize=8, textColor=sev_col, alignment=1)),
                Paragraph(f.get("detail","")[:120], ParagraphStyle("FD", fontName="Helvetica", fontSize=7.5, textColor=colors.HexColor("#334155"))),
            ])
        ft = Table(f_data, colWidths=[1.3*inch, 1.5*inch, 0.7*inch, 3.5*inch])
        ft.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1e293b")),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.HexColor("#f8fafc"),colors.white]),
            ("BOX",(0,0),(-1,-1),0.5,colors.HexColor("#e2e8f0")),
            ("INNERGRID",(0,0),(-1,-1),0.3,colors.HexColor("#f1f5f9")),
            ("LEFTPADDING",(0,0),(-1,-1),8),
            ("RIGHTPADDING",(0,0),(-1,-1),8),
            ("TOPPADDING",(0,0),(-1,-1),5),
            ("BOTTOMPADDING",(0,0),(-1,-1),5),
            ("VALIGN",(0,0),(-1,-1),"TOP"),
        ]))
        elements.append(ft)
    elements.append(Spacer(1, 0.18*inch))

    # Security headers
    h_analysis = scan_data.get("headers_analysis", {})
    present = h_analysis.get("present", {})
    missing = h_analysis.get("missing", {})
    h_score = h_analysis.get("score", 0)
    elements.append(Paragraph(f"<b>Security Headers</b> — Score: {h_score}%",
        ParagraphStyle("HH", fontName="Helvetica-Bold", fontSize=12, textColor=colors.HexColor("#0f172a"), spaceAfter=6)))
    hrows = [["Header", "Status", "Value / Note"]]
    for h, meta in present.items():
        hrows.append([h, "✓ Present", meta.get("value","")[:60]])
    for h, meta in missing.items():
        hrows.append([h, "✗ Missing", meta.get("desc","")])
    ht2 = Table([[
        Paragraph(r[0], ParagraphStyle("HR", fontName="Helvetica-Bold" if i==0 else "Helvetica", fontSize=8, textColor=colors.white if i==0 else colors.HexColor("#1e293b"))),
        Paragraph(r[1], ParagraphStyle("HS", fontName="Helvetica-Bold" if i==0 else "Helvetica", fontSize=8,
            textColor=colors.white if i==0 else (colors.HexColor("#16a34a") if "✓" in r[1] else colors.HexColor("#dc2626")))),
        Paragraph(str(r[2])[:80], ParagraphStyle("HV", fontName="Helvetica", fontSize=7.5, textColor=colors.white if i==0 else colors.HexColor("#334155"))),
    ] for i, r in enumerate(hrows)], colWidths=[2.3*inch, 1.1*inch, 3.6*inch])
    ht2.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1e293b")),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.HexColor("#f8fafc"),colors.white]),
        ("BOX",(0,0),(-1,-1),0.5,colors.HexColor("#e2e8f0")),
        ("INNERGRID",(0,0),(-1,-1),0.3,colors.HexColor("#f1f5f9")),
        ("LEFTPADDING",(0,0),(-1,-1),8),
        ("TOPPADDING",(0,0),(-1,-1),5),
        ("BOTTOMPADDING",(0,0),(-1,-1),5),
    ]))
    elements.append(ht2)
    elements.append(Spacer(1, 0.2*inch))

    # Prioritized fix roadmap — "what should I fix first?"
    priority_fixes = intelligence.prioritize_findings(findings, top_n=5)
    if priority_fixes:
        elements.append(Paragraph("<b>Fix Priority Roadmap</b>",
            ParagraphStyle("PH", fontName="Helvetica-Bold", fontSize=12, textColor=colors.HexColor("#0f172a"), spaceAfter=6)))
        p_rows = [["#", "Finding", "Severity", "OWASP / Business Asset", "Why fix first"]]
        for p in priority_fixes:
            p_rows.append([
                str(p["rank"]), f'{p["test"]} — {p["result"]}', p["severity"],
                f'{p["owasp"]}\n{p["asset"]}', p["why"],
            ])
        pt = Table([[
            Paragraph(str(r[0]), ParagraphStyle("PR", fontName="Helvetica-Bold", fontSize=8,
                textColor=colors.white if i == 0 else SEV_COLORS.get(p_rows[i][2] if i else "", colors.HexColor("#1e293b")), alignment=1)),
            Paragraph(str(r[1]), ParagraphStyle("PF", fontName="Helvetica-Bold" if i == 0 else "Helvetica", fontSize=8,
                textColor=colors.white if i == 0 else colors.HexColor("#0f172a"))),
            Paragraph(str(r[2]), ParagraphStyle("PS", fontName="Helvetica-Bold", fontSize=8,
                textColor=colors.white if i == 0 else SEV_COLORS.get(r[2], colors.grey))),
            Paragraph(str(r[3]).replace("\n", "<br/>"), ParagraphStyle("PA", fontName="Helvetica", fontSize=7.5,
                textColor=colors.white if i == 0 else colors.HexColor("#334155"))),
            Paragraph(str(r[4]), ParagraphStyle("PW", fontName="Helvetica", fontSize=7.5,
                textColor=colors.white if i == 0 else colors.HexColor("#334155"))),
        ] for i, r in enumerate(p_rows)], colWidths=[0.35*inch, 1.9*inch, 0.75*inch, 2.1*inch, 1.9*inch])
        pt.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1e293b")),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.HexColor("#f8fafc"),colors.white]),
            ("BOX",(0,0),(-1,-1),0.5,colors.HexColor("#e2e8f0")),
            ("INNERGRID",(0,0),(-1,-1),0.3,colors.HexColor("#f1f5f9")),
            ("LEFTPADDING",(0,0),(-1,-1),8),
            ("RIGHTPADDING",(0,0),(-1,-1),8),
            ("TOPPADDING",(0,0),(-1,-1),5),
            ("BOTTOMPADDING",(0,0),(-1,-1),5),
            ("VALIGN",(0,0),(-1,-1),"TOP"),
        ]))
        elements.append(pt)
        elements.append(Spacer(1, 0.2*inch))

    # Attack path chains (if any fired for this scan)
    attack_paths = intelligence.build_attack_paths(findings)
    if attack_paths:
        elements.append(Paragraph("<b>Attack Path Analysis</b>",
            ParagraphStyle("APH", fontName="Helvetica-Bold", fontSize=12, textColor=colors.HexColor("#0f172a"), spaceAfter=6)))
        for path in attack_paths:
            chain_text = " → ".join(s["label"] for s in path["stages"]) + " → Impact"
            elements.append(Paragraph(
                f'<b>[{path["severity"]}] {path["title"]}</b><br/>'
                f'<font size=8 color="#334155">{chain_text}</font><br/>'
                f'<font size=8 color="#64748b">{path["impact"]}</font>',
                ParagraphStyle("AP", fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#0f172a"), spaceAfter=8)))
        elements.append(Spacer(1, 0.1*inch))

    # Footer
    elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0")))
    elements.append(Spacer(1, 0.08*inch))
    elements.append(Paragraph("<font color='#94a3b8' size='8'>Generated by AuthGuard — Authentication Bypass Detection Platform · For authorized security testing only</font>",
        ParagraphStyle("FT", fontName="Helvetica", fontSize=8, textColor=colors.HexColor("#94a3b8"), alignment=1)))

    doc.build(elements)
    return filename
