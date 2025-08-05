import os
import shutil
from datetime import datetime
from docxtpl import DocxTemplate, RichText, InlineImage
from jinja2 import Environment
from io import BytesIO
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
import base64
import pandas as pd
from docx import Document
from collections import defaultdict

class WordTemplateGenerator:
    SEVERITY_COLORS = {
        "CRITICAL": "8B0000",
        "HIGH": "FF0000",
        "MEDIUM": "FFA500",
        "LOW": "0000FF"
    }

    def __init__(self, template_dir="static"):
        self.template_dir = template_dir

    def severity_formatter(self, severity):
        if not severity or not isinstance(severity, str) or severity.strip() == "":
            return RichText("", color="000000")
        severity_upper = severity.strip().upper()
        color = self.SEVERITY_COLORS.get(severity_upper, "000000")
        return RichText(severity.capitalize(), color=color)

    def copy_template(self, template_name, company_name):
        template_path = os.path.join(self.template_dir, template_name)
        output_filename = f"{company_name}_VAPT_Report.docx"
        output_path = os.path.join(self.template_dir, output_filename)
        shutil.copyfile(template_path, output_path)
        return output_path

    def build_summary_table(self, doc, summary_df, placeholder_text=None):
        if summary_df is None or summary_df.empty:
            doc.add_paragraph("No summary data available.")
            return

        # Create table structure
        table = doc.add_table(rows=2, cols=9)
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        table.style = 'Table Grid'

        first_row = table.rows[0].cells
        second_row = table.rows[1].cells

        first_row[0].text = "Host"
        first_row[0].merge(second_row[0])

        risk_categories = ['Critical', 'High', 'Medium', 'Low']
        risk_colors = {
            'Critical': RGBColor(192, 0, 0),
            'High': RGBColor(255, 0, 0),
            'Medium': RGBColor(237, 125, 49),
            'Low': RGBColor(47, 84, 150)
        }

        col_idx = 1
        for risk in risk_categories:
            merged_cell = first_row[col_idx]
            merged_cell.text = risk
            merged_cell.merge(first_row[col_idx + 1])

            for para in merged_cell.paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in para.runs:
                    run.font.name = 'Cambria'
                    run.font.size = Pt(12)
                    run.bold = True
                    run.font.color.rgb = risk_colors[risk]

            shading = OxmlElement('w:shd')
            shading.set(qn('w:fill'), "EDEDED")
            merged_cell._tc.get_or_add_tcPr().append(shading)

            second_row[col_idx].text = "Initial"
            second_row[col_idx + 1].text = "Final"
            col_idx += 2

        for cell in second_row[1:]:
            for para in cell.paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in para.runs:
                    run.font.name = 'Cambria'
                    run.font.size = Pt(11)
                    run.bold = True
            shading = OxmlElement('w:shd')
            shading.set(qn('w:fill'), "EDEDED")
            cell._tc.get_or_add_tcPr().append(shading)

        for _, row in summary_df.iterrows():
            cells = table.add_row().cells
            for i, col in enumerate(summary_df.columns):
                cells[i].text = str(row[col])
                for para in cells[i].paragraphs:
                    para.alignment = WD_ALIGN_PARAGRAPH.CENTER if i > 0 else WD_ALIGN_PARAGRAPH.LEFT
                    for run in para.runs:
                        run.font.name = 'Cambria'
                        run.font.size = Pt(11)

    def build_vulnerability_findings(self, doc, vuln_df, placeholder_text="DETAILED_VULN_FINDINGS"):
        if vuln_df is None or vuln_df.empty:
            doc.add_paragraph("No vulnerabilities detected.")
            return

        risk_prefix = {'Critical': 'C', 'High': 'H', 'Medium': 'M', 'Low': 'L'}
        risk_colors = {
            'Critical': RGBColor(192, 0, 0),
            'High': RGBColor(255, 0, 0),
            'Medium': RGBColor(237, 125, 49),
            'Low': RGBColor(47, 84, 150)
        }
        risk_order = ['Critical', 'High', 'Medium', 'Low']
        risk_counters = defaultdict(int)

        df = vuln_df.rename(columns={'Plugin_Output': 'Plugin Output', 'See_Also': 'See Also'}, errors='ignore')

        def add_bold_label(text):
            p = doc.add_paragraph()
            run = p.add_run(text)
            run.bold = True

        def add_plugin_output_box(host, output_text):
            table = doc.add_table(rows=1, cols=1)
            cell = table.cell(0, 0)
            cell.text = f"Host: {host}\n\nOutput:\n{output_text}"
            shading = OxmlElement('w:shd')
            shading.set(qn('w:fill'), "EDEDED")
            cell._tc.get_or_add_tcPr().append(shading)
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.font.name = 'Courier New'
                    run.font.size = Pt(10)

        for risk_level in risk_order:
            prefix = risk_prefix.get(risk_level, 'U')
            risk_df = df[df['Risk'] == risk_level]
            if risk_df.empty:
                continue

            grouped = risk_df.groupby('Name')
            for name, group in grouped:
                risk_counters[prefix] += 1
                title = f"{prefix}{risk_counters[prefix]}: {name}"

                # Add paragraph as Heading 1 (for TOC)
                p = doc.add_paragraph(title, style='Heading 1')
                run = p.runs[0]  # Heading run
                run.bold = True
                run.font.color.rgb = risk_colors[risk_level]
                run.font.name = 'Cambria'  # ✅ Set font to Cambria
                run.font.size = Pt(12)
                # Also explicitly set paragraph font
                p.style.font.name = 'Cambria'

                doc.add_paragraph('')
                first = group.iloc[0]


                if pd.notna(first.get('Synopsis')):
                    add_bold_label("Synopsis:")
                    doc.add_paragraph(str(first['Synopsis']))

                if pd.notna(first.get('Description')):
                    add_bold_label("Description:")
                    description_text = " ".join(line.strip() for line in str(first['Description']).splitlines() if line.strip())
                    para = doc.add_paragraph(description_text)
                    para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

                    # Set font and spacing explicitly
                    for run in para.runs:
                        run.font.name = 'Cambria'
                        run.font.size = Pt(12)
                    para.paragraph_format.space_after = Pt(0)  # Remove extra space after paragraph


                if 'Host' in group.columns:
                    add_bold_label("Affected IP Addresses:")
                    hosts = group['Host'].dropna().astype(str).unique()
                    doc.add_paragraph(', '.join(hosts) if len(hosts) else 'No specific hosts identified.')

                if 'Plugin Output' in group.columns:
                    add_bold_label("Plugin Output:")
                    for _, row in group.iterrows():
                        host = row.get('Host', 'Unknown Host')
                        output = row.get('Plugin Output', '')
                        if pd.notna(output) and str(output).strip():
                            add_plugin_output_box(str(host), str(output))
                        else:
                            doc.add_paragraph(f"No specific plugin output for Host: {host}")

                if pd.notna(first.get('Solution')):
                    add_bold_label("Remediation:")
                    doc.add_paragraph(str(first['Solution']))

                if pd.notna(first.get('See Also')):
                    add_bold_label("Reference:")
                    doc.add_paragraph(str(first['See Also']))

                doc.add_paragraph('')

    def _add_table_with_styling(self, doc, df, display_columns, title):
        doc.add_heading(title, level=1)
        if df is None or df.empty:
            doc.add_paragraph(f"No data available for {title}.")
            return

        if not all(col in df.columns for col in display_columns):
            doc.add_paragraph(f"Required columns for {title} ({', '.join(display_columns)}) are missing.")
            return

        table = doc.add_table(rows=1, cols=len(display_columns))
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.style = 'Table Grid'

        hdr_cells = table.rows[0].cells
        for i, col in enumerate(display_columns):
            cell = hdr_cells[i]
            cell.text = col
            for paragraph in cell.paragraphs:
                paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in paragraph.runs:
                    run.font.name = 'Cambria'
                    run.font.size = Pt(12)
                    run.bold = True
            shading_elm = OxmlElement('w:shd')
            shading_elm.set(qn('w:fill'), "EDEDED")
            cell._tc.get_or_add_tcPr().append(shading_elm)

        for _, row in df[display_columns].iterrows():
            cells = table.add_row().cells
            for i, col in enumerate(display_columns):
                cells[i].text = str(row[col])
                for paragraph in cells[i].paragraphs:
                    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    for run in paragraph.runs:
                        run.font.name = 'Cambria'
                        run.font.size = Pt(12)
        doc.add_paragraph('')

    def generate_report(self, data, images=None, summary_df=None, vuln_df=None, os_enum_df=None, port_enum_df=None):
        try:
            company_name = data["company_name"].strip()
            vapt_type = data["vapt_type"].strip().lower()
            template_name = "Internal VAPT Template.docx" if vapt_type == "internal" else "External VAPT Template.docx"

            initiated_date = datetime.strptime(data["initiated_date"], "%d/%m/%Y").strftime("%d/%m/%Y")
            report_date_full = datetime.today().strftime("%d %B %Y")
            report_date_short = datetime.today().strftime("%d/%m/%Y")

            title_map = {"M": "Mr.", "F": "Ms."}
            creator_full = f"{title_map.get(data['creator_gender'].upper(), '')} {data['creator_name']}"
            client_full = f"{title_map.get(data['client_gender'].upper(), '')} {data['client_name']}"

            context = {
                "COMPANY_NAME": company_name,
                "INITIATED_DATE": initiated_date,
                "REPORT_DATE_FULL": report_date_full,
                "REPORT_DATE_SHORT": report_date_short,
                "CREATOR_FULL_NAME": creator_full,
                "CLIENT_FULL_NAME": client_full,
                "NUMBER_OF_IPS": int(data["num_ips"]),
                "SEVERITY_1": data["severity1"],
                "SEVERITY_2": data["severity2"],
                "SEVERITY_3": data["severity3"],
                "SEVERITY_4": data["severity4"],
                "RISK_SUMMARY_TABLE": "RISK_TABLE_PLACEHOLDER",
                "DETAILED_VULN_FINDINGS": "VULNS_PLACEHOLDER",
                "OS_ENUM_TABLE": "OS_ENUM_PLACEHOLDER",
                "PORT_ENUM_TABLE": "PORT_ENUM_PLACEHOLDER"
            }

            template_path = self.copy_template(template_name, company_name)
            doc = DocxTemplate(template_path)

            if images:
                for key, img_b64 in images.items():
                    if img_b64:
                        img_stream = BytesIO(base64.b64decode(img_b64))
                        context[key] = InlineImage(doc, img_stream, width=Inches(6.0))

            env = Environment()
            env.filters["severity_color"] = self.severity_formatter
            doc.render(context, jinja_env=env)
            doc.save(template_path)

            docx_obj = Document(template_path)

            # Replace Risk Summary Table
            for para in docx_obj.paragraphs:
                if "RISK_TABLE_PLACEHOLDER" in para.text:
                    self.build_summary_table(docx_obj, summary_df)
                    para._element.getparent().remove(para._element)
                    break

            # Replace OS Enumeration
            for para in docx_obj.paragraphs:
                if "OS_ENUM_PLACEHOLDER" in para.text:
                    self._add_table_with_styling(docx_obj, os_enum_df, ["Host", "OS Name"], "Operating System Enumeration")
                    para._element.getparent().remove(para._element)
                    break

            # Replace Port Enumeration
            for para in docx_obj.paragraphs:
                if "PORT_ENUM_PLACEHOLDER" in para.text:
                    self._add_table_with_styling(docx_obj, port_enum_df, ["Host", "Port"], "Port Enumeration Details")
                    para._element.getparent().remove(para._element)
                    break

            # Replace Vulnerability Findings
            for para in docx_obj.paragraphs:
                if "VULNS_PLACEHOLDER" in para.text:
                    self.build_vulnerability_findings(docx_obj, vuln_df, placeholder_text="VULNS_PLACEHOLDER")
                    para._element.getparent().remove(para._element)
                    break

            docx_obj.save(template_path)
            return True, f"✅ Report generated: {template_path}", template_path

        except Exception as e:
            return False, f"❌ Error in data processing: {e}", None
