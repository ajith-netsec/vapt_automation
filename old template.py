import uuid
import pandas as pd
from flask import Flask, render_template, request, send_file
from docx import Document
from docx.shared import Pt, RGBColor
from openpyxl.styles import Font
from collections import defaultdict
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from io import BytesIO
import matplotlib
matplotlib.use('Agg')  # Use non-GUI backend suitable for web apps
import matplotlib.pyplot as plt
import seaborn as sns
import base64
import re

app = Flask(__name__)
memory_store = {}

def generate_os_enum_chart(df):
    print(df['Name'].unique())

    # Step 1: Filter for OS Identification rows
    df_os = df[df['Name'].str.strip() == 'OS Identification']


    # Step 2: Extract Host and OS Name from Plugin Output
    def extract_os(text):
        match = re.search(r'The remote host is running\s+(.*)', str(text))
        return match.group(1).strip() if match else None

    df_os = df_os[['Host', 'Plugin Output']].dropna()
    df_os['OS Name'] = df_os['Plugin Output'].apply(extract_os)
    df_os = df_os.dropna(subset=['OS Name'])

    # Step 3: Count OS types
    os_counts = df_os['OS Name'].value_counts().sort_values(ascending=True)

    # Step 4: Plot OS distribution using barh()
    img_uri = None
    if not os_counts.empty:
        plt.figure(figsize=(10, max(3, len(os_counts) * 0.5)))
        os_counts.plot(kind='barh', color='lightblue')
        plt.xlabel('Number of Hosts')
        plt.ylabel('Operating System')
        plt.title('Operating System Enumeration')

        img = BytesIO()
        plt.tight_layout()
        plt.savefig(img, format='png')
        plt.close()
        img.seek(0)
        img_uri = base64.b64encode(img.read()).decode('utf-8')

    return df_os, img_uri

@app.route('/')
def index():
    return render_template('upload.html')

@app.route('/process-files', methods=['POST'])
def process_files():
    vuln_file = request.files.get('vuln_file')
    port_file = request.files.get('port_file')
    company = request.form.get('company', '').strip()

    if not vuln_file or not port_file or not company:
        return "Missing file(s) or company name", 400

    safe_company = company.replace(" ", "_")
    download_id = str(uuid.uuid4())

    # --- Vulnerability Processing ---
    df_vuln = pd.read_csv(vuln_file)
    valid_risks = ['Critical', 'High', 'Medium', 'Low']
    if 'Risk' not in df_vuln.columns:
        return "No 'Risk' column found in vulnerability CSV", 400

    df_vuln = df_vuln[df_vuln['Risk'].isin(valid_risks)]
    df_vuln['Risk'] = pd.Categorical(df_vuln['Risk'], categories=valid_risks, ordered=True)

    columns_to_remove = ['Plugin ID', 'CVE', 'CVSS v2.0 Base Score']
    df_vuln = df_vuln.drop(columns=[col for col in columns_to_remove if col in df_vuln.columns], errors='ignore')
    dedup_columns = ['Risk', 'Host', 'Name', 'Synopsis', 'Description']
    df_vuln = df_vuln.drop_duplicates(subset=[col for col in dedup_columns if col in df_vuln.columns])
    df_vuln = df_vuln.sort_values(by=['Risk', 'Name'] if 'Name' in df_vuln.columns else ['Risk'])

    # --- Port Processing ---
    df_port = pd.read_csv(port_file)
    df_port = df_port[df_port['Port'] != 0]
    df_port = df_port.dropna(subset=['Host'])
    df_port = df_port[['Host', 'Plugin Output', 'Port']]
    df_port['Port'] = df_port['Port'].astype(int)

    # --- Generate Port Heatmap ---
    df_heatmap = df_port[['Host', 'Port']].drop_duplicates()
    port_heatmap_uri = None

    if not df_heatmap.empty:
        heatmap_data = df_heatmap.pivot_table(index='Port', columns='Host', aggfunc=lambda x: 1, fill_value=0)
        if not heatmap_data.empty:
            plt.figure(figsize=(max(10, len(heatmap_data.columns) * 0.4), 6))
            sns.heatmap(heatmap_data, annot=False, fmt='d', cmap='YlOrRd', cbar=False, linewidths=0.5, linecolor='gray')
            plt.title('Port Enumeration')
            plt.xlabel('Host IP')
            plt.ylabel('Port Number')
            plt.xticks(rotation=90)

            img = BytesIO()
            plt.tight_layout()
            plt.savefig(img, format='png')
            plt.close()
            img.seek(0)
            port_heatmap_uri = base64.b64encode(img.read()).decode('utf-8')

    # --- OS Enumeration ---
    df_os_enum, os_enum_uri = generate_os_enum_chart(df_vuln)

    memory_store[download_id] = {
        'vuln': df_vuln,
        'port': df_port,
        'os_enum': df_os_enum
    }

    return render_template(
        'table.html',
        vuln_column_names=list(df_vuln.columns),
        vuln_row_data=df_vuln.values.tolist(),
        port_column_names=list(df_port.columns),
        port_row_data=df_port.values.tolist(),
        os_enum_column_names=list(df_os_enum.columns),
        os_enum_row_data=df_os_enum.values.tolist(),
        download_id=download_id,
        company=safe_company,
        port_heatmap_uri=port_heatmap_uri,
        os_enum_uri=os_enum_uri
    )

@app.route('/download-excel/<report_type>/<company>/<download_id>')
def download_excel(report_type, company, download_id):
    if download_id not in memory_store or report_type not in memory_store[download_id]:
        return "Data not found", 404

    df = memory_store[download_id][report_type]
    excel_stream = BytesIO()

    with pd.ExcelWriter(excel_stream, engine='openpyxl') as writer:
        df.to_excel(writer, index=False, sheet_name='Report')
        workbook = writer.book
        worksheet = writer.sheets['Report']

        header_font = Font(name='Cambria', size=12, bold=True)
        data_font = Font(name='Cambria', size=12)

        for cell in worksheet[1]:
            cell.font = header_font
        for row in worksheet.iter_rows(min_row=2):
            for cell in row:
                cell.font = data_font

    excel_stream.seek(0)
    return send_file(
        excel_stream,
        as_attachment=True,
        download_name=f"{company}_{report_type}_report.xlsx",
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )

@app.route('/download-word/<report_type>/<company>/<download_id>')
def download_word(report_type, company, download_id):
    if download_id not in memory_store or report_type not in memory_store[download_id]:
        return "Data not found", 404

    df = memory_store[download_id][report_type]
    doc = Document()
    style = doc.styles['Normal']
    style.font.name = 'Cambria'
    style.font.size = Pt(12)

    if report_type == 'vuln':
        risk_prefix = {'Critical': 'C', 'High': 'H', 'Medium': 'M', 'Low': 'L'}
        risk_colors = {
            'Critical': RGBColor(192, 0, 0),
            'High': RGBColor(255, 0, 0),
            'Medium': RGBColor(237, 125, 49),
            'Low': RGBColor(47, 84, 150)
        }
        risk_order = ['Critical', 'High', 'Medium', 'Low']
        risk_counters = defaultdict(int)

        def add_bold_label(label):
            p = doc.add_paragraph()
            run = p.add_run(label)
            run.bold = True

        def add_plugin_output_box(doc, host, output_text):
            table = doc.add_table(rows=1, cols=1)
            cell = table.cell(0, 0)
            cell.text = f"{host}\n\n{output_text}"
            shading_elm = OxmlElement('w:shd')
            shading_elm.set(qn('w:fill'), "EDEDED")
            cell._tc.get_or_add_tcPr().append(shading_elm)
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.font.name = 'Courier New'
                    run.font.size = Pt(10)

        for risk_level in risk_order:
            prefix = risk_prefix[risk_level]
            risk_df = df[df['Risk'] == risk_level]
            if risk_df.empty:
                continue
            grouped = risk_df.groupby('Name')
            for name, group in grouped:
                risk_counters[prefix] += 1
                title = f"{prefix}{risk_counters[prefix]}: {name}"
                p = doc.add_paragraph()
                run = p.add_run(title)
                run.bold = True
                run.font.color.rgb = risk_colors[risk_level]

                first = group.iloc[0]
                if pd.notna(first.get('Synopsis')):
                    add_bold_label("Synopsis:")
                    doc.add_paragraph(str(first['Synopsis']))
                if pd.notna(first.get('Description')):
                    add_bold_label("Description:")
                    doc.add_paragraph(str(first['Description']))
                if 'Host' in group.columns:
                    add_bold_label("Affected IP Addresses:")
                    for host in group['Host'].dropna().unique():
                        doc.add_paragraph(str(host))
                if 'Plugin Output' in group.columns:
                    add_bold_label("Plugin Output:")
                    for _, row in group.iterrows():
                        host = row.get('Host', 'Unknown')
                        output = row.get('Plugin Output', '')
                        if pd.notna(output) and str(output).strip():
                            add_plugin_output_box(doc, str(host), str(output))
                if pd.notna(first.get('Solution')):
                    add_bold_label("Remediation:")
                    doc.add_paragraph(str(first['Solution']))
                if pd.notna(first.get('See Also')):
                    add_bold_label("Reference:")
                    doc.add_paragraph(str(first['See Also']))
                doc.add_paragraph('---')

    else:
        doc.add_heading(f'{report_type.capitalize()} Report', level=1)
        display_columns = list(df.columns)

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

        for _, row in df.iterrows():
            cells = table.add_row().cells
            for i, col in enumerate(display_columns):
                cells[i].text = str(row[col])
                for paragraph in cells[i].paragraphs:
                    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    for run in paragraph.runs:
                        run.font.name = 'Cambria'
                        run.font.size = Pt(12)

    word_stream = BytesIO()
    doc.save(word_stream)
    word_stream.seek(0)

    return send_file(
        word_stream,
        as_attachment=True,
        download_name=f"{company}_{report_type}_report.docx",
        mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    )

if __name__ == '__main__':
    app.run(debug=True)
