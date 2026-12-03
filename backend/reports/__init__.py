"""Report generation package (HTML, pure-Python PDF, JSON)."""

from backend.reports.html_report import render_html_report
from backend.reports.pdf_report import render_pdf_report

__all__ = ["render_html_report", "render_pdf_report"]
