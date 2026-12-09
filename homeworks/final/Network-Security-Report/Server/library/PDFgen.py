from fpdf import FPDF
import os

# Build file path
DIRECTORY = "pdf-report"
os.makedirs(DIRECTORY, exist_ok = True)
FILE_PATH = os.path.join(DIRECTORY , "report.pdf")

def pdf_maker(suspicious_ips, overall_assessment):
    pdf = FPDF()
    pdf.add_page()

    # Heading 1: bold, 30pt
    pdf.set_font("Helvetica", style="B", size=30)
    pdf.cell(0, 15, "Suspicious IPs", new_x="LMARGIN", new_y="NEXT")

    # IP list: regular, 12pt, one per line
    pdf.set_font("Helvetica", size=12)
    for ip_address in suspicious_ips:
        pdf.cell(0, 8, ip_address, new_x="LMARGIN", new_y="NEXT")

    pdf.ln(10)  # gap between sections

    # Heading 2: bold, 30pt
    pdf.set_font("Helvetica", style="B", size=30)
    pdf.cell(0, 15, "Overall Assessment", new_x="LMARGIN", new_y="NEXT")

    # Assessment text: multi_cell wraps long text across lines
    pdf.set_font("Helvetica", size=12)
    pdf.multi_cell(0, 8, overall_assessment, new_x="LMARGIN", new_y="NEXT")

    pdf.output("report.pdf")