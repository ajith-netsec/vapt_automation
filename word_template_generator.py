import os
import shutil
from datetime import datetime
from docxtpl import DocxTemplate, RichText
from jinja2 import Environment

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
        """
        Safely format the severity label with color. Empty or invalid inputs are handled gracefully.
        """
        if not severity or not isinstance(severity, str) or severity.strip() == "":
            return RichText("", color="000000")  # blank cell
        severity_upper = severity.strip().upper()
        color = self.SEVERITY_COLORS.get(severity_upper, "000000")
        return RichText(severity.capitalize(), color=color)

    def copy_template(self, template_name, company_name):
        """
        Copies the selected template and returns the new path.
        """
        template_path = os.path.join(self.template_dir, template_name)
        output_filename = f"{company_name}_VAPT_Report.docx"
        output_path = os.path.join(self.template_dir, output_filename)
        shutil.copyfile(template_path, output_path)
        return output_path

    def fill_template(self, template_path, context):
        """
        Fills the template with the provided context and returns (success_flag, message).
        """
        try:
            doc = DocxTemplate(template_path)
            env = Environment()
            env.filters["severity_color"] = self.severity_formatter
            doc.render(context, jinja_env=env)
            doc.save(template_path)
            return True, f"✅ Report generated: {template_path}"
        except Exception as e:
            return False, f"❌ Template rendering failed: {e}"

    def generate_report(self, data):
        """
        Wrapper that receives form data, copies and fills the template, and returns the path or error.
        """
        try:
            company_name = data["company_name"].strip()
            vapt_type = data["vapt_type"].strip().lower()
            template_name = "Internal VAPT Template.docx" if vapt_type == "internal" else "External VAPT Template.docx"

            # Format dates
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
            success, message = self.fill_template(template_path, context)
            return success, message, template_path if success else None

        except Exception as e:
            return False, f"❌ Error in data processing: {e}", None
