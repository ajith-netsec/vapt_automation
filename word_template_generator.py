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
        if summary_df.empty:
            doc.add_paragraph("No summary data available.")
            return

        # Find placeholder paragraph index
        target_idx = None
        for i, para in enumerate(doc.paragraphs):
            if placeholder_text and placeholder_text in para.text:
                target_idx = i
                break

        if target_idx is not None:
            p = doc.paragraphs[target_idx]._element
            p.getparent().remove(p)
            table = doc.add_table(rows=2, cols=9)
        else:
            table = doc.add_table(rows=2, cols=9)
            doc.add_paragraph("⚠️ Placeholder not found. Table added at end.")

        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        table.style = 'Table Grid'

        first_row = table.rows[0].cells
        second_row = table.rows[1].cells

        first_row[0].text = "Host"
        first_row[0].merge(second_row[0])

        risk_categories = ['Critical', 'High', 'Medium', 'Low']  # ✅ DECLARE HERE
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


    def generate_report(self, data, images=None, summary_df=None):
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
                "SEVERITY_4": data["severity4"]
            }

            template_path = self.copy_template(template_name, company_name)
            doc = DocxTemplate(template_path)

            if images:
                for key, img_b64 in images.items():
                    if img_b64:
                        img_stream = BytesIO(base64.b64decode(img_b64))
                        context[key] = InlineImage(doc, img_stream, width=Inches(6.0))

            context["RISK_SUMMARY_TABLE"] = "TO_BE_REPLACED_BY_TABLE"
            env = Environment()
            env.filters["severity_color"] = self.severity_formatter
            doc.render(context, jinja_env=env)
            doc.save(template_path)

            if summary_df is not None:
                docx_obj = Document(template_path)
                for para in docx_obj.paragraphs:
                    if "TO_BE_REPLACED_BY_TABLE" in para.text:
                        self.build_summary_table(docx_obj, summary_df)
                        p = para._element
                        p.getparent().remove(p)
                        break
                docx_obj.save(template_path)

            return True, f"✅ Report generated: {template_path}", template_path

        except Exception as e:
            return False, f"❌ Error in data processing: {e}", None
