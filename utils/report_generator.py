from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.units import inch
from datetime import datetime
import openpyxl
from openpyxl.styles import Font, Alignment, PatternFill
import os
from config import REPORTS_DIR


class ReportGenerator:
    def __init__(self):
        self.reports_dir = REPORTS_DIR

    def generate_pdf_report(self, stats, recent_attacks, top_ips, filename=None):
        """Генерировать PDF отчет"""
        if not filename:
            filename = f"saqshy_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

        filepath = os.path.join(self.reports_dir, filename)

        doc = SimpleDocTemplate(filepath, pagesize=A4)
        elements = []
        styles = getSampleStyleSheet()

        # Заголовок
        title = Paragraph("<b>SAQSHY Security Report</b>", styles['Title'])
        elements.append(title)
        elements.append(Spacer(1, 0.3 * inch))

        # Дата
        date_text = Paragraph(f"Generated: {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}", styles['Normal'])
        elements.append(date_text)
        elements.append(Spacer(1, 0.3 * inch))

        # Статистика
        stats_data = [
            ['Metric', 'Value'],
            ['Total Attacks', str(stats.get('total_attacks', 0))],
            ['Blocked IPs', str(stats.get('blocked', 0))],
            ['Active Threats', str(stats.get('active', 0))],
            ['Systems', str(stats.get('systems', 0))]
        ]

        stats_table = Table(stats_data)
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 14),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        elements.append(Paragraph("<b>Statistics Summary</b>", styles['Heading2']))
        elements.append(Spacer(1, 0.2 * inch))
        elements.append(stats_table)
        elements.append(Spacer(1, 0.5 * inch))

        # Последние атаки
        if recent_attacks:
            elements.append(Paragraph("<b>Recent Attacks</b>", styles['Heading2']))
            elements.append(Spacer(1, 0.2 * inch))

            attacks_data = [['Time', 'Type', 'IP', 'Severity']]
            for attack in recent_attacks[:10]:
                attacks_data.append([
                    str(attack[0]),
                    str(attack[1]),
                    str(attack[2]),
                    str(attack[3])
                ])

            attacks_table = Table(attacks_data)
            attacks_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 12),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))

            elements.append(attacks_table)

        # Топ IP адресов
        if top_ips:
            elements.append(Spacer(1, 0.5 * inch))
            elements.append(Paragraph("<b>Top Attacking IPs</b>", styles['Heading2']))
            elements.append(Spacer(1, 0.2 * inch))

            ips_data = [['IP Address', 'Attack Count']]
            for ip, count in top_ips[:10]:
                ips_data.append([str(ip), str(count)])

            ips_table = Table(ips_data)
            ips_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))

            elements.append(ips_table)

        doc.build(elements)
        return filepath

    def generate_excel_report(self, logs_data, alerts_data, filename=None):
        """Генерировать Excel отчет"""
        if not filename:
            filename = f"saqshy_data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"

        filepath = os.path.join(self.reports_dir, filename)

        wb = openpyxl.Workbook()

        # Лист с логами
        ws_logs = wb.active
        ws_logs.title = "Logs"

        # Заголовки
        headers = ['ID', 'IP Address', 'Request', 'Status', 'Timestamp']
        ws_logs.append(headers)

        # Стиль заголовков
        header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")

        for cell in ws_logs[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center')

        # Данные логов
        for log in logs_data:
            ws_logs.append(log)

        # Автоширина колонок
        for column in ws_logs.columns:
            max_length = 0
            column = [cell for cell in column]
            for cell in column:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(cell.value)
                except:
                    pass
            adjusted_width = (max_length + 2)
            ws_logs.column_dimensions[column[0].column_letter].width = adjusted_width

        # Лист с алертами
        ws_alerts = wb.create_sheet(title="Alerts")

        alert_headers = ['ID', 'IP Address', 'Attack Type', 'Severity', 'Detected At']
        ws_alerts.append(alert_headers)

        for cell in ws_alerts[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center')

        for alert in alerts_data:
            ws_alerts.append(alert)

        for column in ws_alerts.columns:
            max_length = 0
            column = [cell for cell in column]
            for cell in column:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(cell.value)
                except:
                    pass
            adjusted_width = (max_length + 2)
            ws_alerts.column_dimensions[column[0].column_letter].width = adjusted_width

        wb.save(filepath)
        return filepath


# Глобальный экземпляр
report_generator = ReportGenerator()