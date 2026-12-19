#!/usr/bin/env python3
"""
NetSpecter — Gelişmiş PDF Raporlama Modülü (Türkçe Karakter Destekli)
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from netspecter.config import CONFIG
from netspecter.i18n import attack_label, get_lang, t

# ReportLab bileşenleri
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

logger = logging.getLogger(__name__)

class ReportGenerator:
    def __init__(self):
        self.dir = Path(CONFIG['reports']['output_dir'])
        self.dir.mkdir(parents=True, exist_ok=True)
        self.font_name = 'Helvetica'
        if REPORTLAB_AVAILABLE:
            if self._register_fonts():
                self.font_name = 'DejaVu'
            self.styles = getSampleStyleSheet()
            self._set_font(self.font_name)

    def _set_font(self, font_name):
        """Tüm stillere Türkçe destekli fontu uygular"""
        for style in self.styles.byName.values():
            style.fontName = font_name

    def _register_fonts(self) -> bool:
        """Türkçe karakterler için sistem fontlarını kaydeder"""
        font_paths = [
            '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
            '/usr/share/fonts/truetype/freefont/FreeSans.ttf',
            '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf',
            'C:\\Windows\\Fonts\\arial.ttf'
        ]
        for path in font_paths:
            if os.path.exists(path):
                try:
                    pdfmetrics.registerFont(TTFont('DejaVu', path))
                    return True
                except Exception:
                    continue
        logger.warning("Türkçe font bulunamadı, Helvetica kullanılacak.")
        return False

    def _get_filename(self, prefix: str, ext: str = "pdf") -> str:
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        return str(self.dir / f"{prefix}_{ts}.{ext}")

    def generate_ip_report(self, ip: str, lang: str | None = None):
        """Belirli bir IP için saldırı analiz raporu (PDF) oluşturur (TR/EN)."""
        if not REPORTLAB_AVAILABLE: return None

        l = lang or get_lang()
        from netspecter.storage.database import get_ip_report_data
        try:
            data = get_ip_report_data(ip)
            filename = self._get_filename(f"attack_report_{ip.replace('.','_').replace(':','_')}")
            
            doc_title = t("pdf_ip_doc_title", lang=l, ip=ip)
            doc = SimpleDocTemplate(filename, pagesize=A4, title=doc_title, author="NetSpecter")
            elements = []
            font_name = self.font_name

            elements.append(Paragraph(t("pdf_ip_title", lang=l), self.styles['Title']))
            elements.append(Paragraph(t("pdf_ip_sub", lang=l, ip=ip), self.styles['Heading2']))
            elements.append(Spacer(1, 12))

            summary_text = (
                f"<b>{t('pdf_date', lang=l)}:</b> {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}<br/>"
                f"<b>{t('pdf_ip_attempts', lang=l)}:</b> {len(data['alerts'])}<br/>"
                f"<b>{t('pdf_ip_blocks', lang=l)}:</b> {data['violation_count']}<br/>"
            )
            elements.append(Paragraph(summary_text, self.styles['Normal']))
            elements.append(Spacer(1, 20))

            elements.append(Paragraph(t("pdf_ip_table_hdr", lang=l), self.styles['Heading3']))
            table_data = [[
                t("pdf_col_time", lang=l),
                t("pdf_col_type", lang=l),
                t("pdf_col_port", lang=l),
                t("pdf_col_sev", lang=l),
            ]]
            for a in data['alerts'][:40]:
                table_data.append([
                    str(a['created_at'])[5:19],
                    attack_label(a['attack_type'], lang=l),
                    str(a['dest_port']),
                    f"Sev {a['severity']}"
                ])

            if len(table_data) > 1:
                t_tbl = Table(table_data, colWidths=[120, 150, 80, 80])
                t_tbl.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
                    ('FONTNAME', (0, 0), (-1, -1), font_name),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                ]))
                elements.append(t_tbl)
            else:
                elements.append(Paragraph(t("pdf_no_alerts", lang=l), self.styles['Normal']))
            
            doc.build(elements)
            return filename
        except Exception as e:
            logger.error(f"IP Rapor hatası: {e}")
            return None

    def generate_daily_report(self, lang: str | None = None):
        """Tüm sistem için son 24 saatlik özet raporu (PDF) oluşturur (TR/EN)."""
        if not REPORTLAB_AVAILABLE: return None

        l = lang or get_lang()
        from netspecter.storage.database import get_daily_report_data
        try:
            data = get_daily_report_data()
            filename = self._get_filename("daily_security_summary")
            
            current_date = datetime.now().strftime('%d.%m.%Y')
            doc_title = t("pdf_daily_doc", lang=l, date=current_date)
            doc = SimpleDocTemplate(filename, pagesize=A4, title=doc_title, author="NetSpecter")
            elements = []
            font_name = self.font_name

            elements.append(Paragraph(t("pdf_daily_title", lang=l), self.styles['Title']))
            elements.append(Paragraph(t("pdf_daily_date", lang=l, date=current_date), self.styles['Heading2']))
            elements.append(Spacer(1, 12))

            stats_text = (
                f"<b>{t('pdf_daily_alerts', lang=l)}:</b> {data['alerts_count']}<br/>"
                f"<b>{t('pdf_daily_blocked', lang=l)}:</b> {data['blocked_today']}<br/>"
            )
            elements.append(Paragraph(stats_text, self.styles['Normal']))
            elements.append(Spacer(1, 12))

            elements.append(Paragraph(t("pdf_daily_top", lang=l), self.styles['Heading3']))
            top_ips_table = [[t("pdf_col_src", lang=l), t("pdf_col_count", lang=l)]]
            for item in data['top_ips']:
                top_ips_table.append([str(item['src_ip']), str(item['cnt'])])
            
            if len(top_ips_table) > 1:
                t1 = Table(top_ips_table, colWidths=[200, 100])
                t1.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, -1), font_name),
                ]))
                elements.append(t1)
            else:
                elements.append(Paragraph(t("pdf_daily_none", lang=l), self.styles['Normal']))
            
            doc.build(elements)
            return filename
        except Exception as e:
            logger.error(f"Günlük Rapor hatası: {e}")
            return None

    def generate_json_report(self, stats: dict):
        path = self._get_filename("periodic_report", "json")
        try:
            with open(path, 'w') as f:
                json.dump({'timestamp': datetime.now().isoformat(), 'stats': stats}, f, indent=2)
            return path
        except Exception as e:
            logger.error(f"JSON Rapor hatası: {e}")
            return None

    def generate_report(self, stats: dict):
        """Periyodik / kapanış raporu (ids_ips.py tarafından çağrılır)."""
        path = self.generate_json_report(stats)
        if path:
            logger.info(f"Periyodik rapor oluşturuldu: {path}")
        return path
