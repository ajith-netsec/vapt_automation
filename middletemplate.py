from flask import Flask, render_template, request, redirect, url_for
import uuid
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from io import BytesIO
import base64
import re
from matplotlib.colors import LinearSegmentedColormap
import matplotlib.colors as mcolors

app = Flask(__name__)
memory_store = {}

# ------------------- Data Processing ------------------- #

def process_vulnerability_data(df):
    valid_risks = ['Critical', 'High', 'Medium', 'Low']

    # Normalize headers
    df.columns = df.columns.str.strip().str.replace(" ", "_")
    df = df.rename(columns={"Risk_Factor": "Risk"})

    # Check required columns
    if "Risk" not in df.columns or "Host" not in df.columns:
        print("Missing 'Risk' or 'Host' in data.")
        return df, None

    # Filter and clean
    df_clean = df[df["Risk"].isin(valid_risks)].copy()
    df_clean = df_clean.dropna(subset=["Host"])
    df_clean["Risk"] = pd.Categorical(df_clean["Risk"], categories=valid_risks, ordered=True)

    if df_clean.empty:
        print("No valid data after filtering by risk.")
        return df_clean, None

    # Create pivot
    pivot = df_clean.groupby(["Host", "Risk"], observed=True).size().unstack(fill_value=0)
    pivot = pivot.reindex(columns=valid_risks, fill_value=0)

    # Sort by severity
    severity_weights = pd.Series({"Critical": 4, "High": 3, "Medium": 2, "Low": 1})
    weighted_scores = pivot.dot(severity_weights)
    pivot = pivot.loc[weighted_scores.sort_values(ascending=False).index]

    # Generate heatmap
    img_uri = None
    if not pivot.empty:
        try:
            plt.figure(figsize=(10, max(4, len(pivot) * 0.5)))
            sns.heatmap(pivot, annot=True, fmt='d', cmap='Reds', linewidths=0.5, linecolor='gray')
            plt.title('Vulnerability Severity Heatmap')
            plt.xlabel('Risk Level')
            plt.ylabel('Host')
            plt.tight_layout()

            img = BytesIO()
            plt.savefig(img, format='png')
            plt.close()
            img.seek(0)
            img_uri = base64.b64encode(img.read()).decode('utf-8')
        except Exception as e:
            print("Error during heatmap generation:", e)

    return df_clean, img_uri

def process_port_data(df):
    df_clean = df[df['Port'] != 0].dropna(subset=['Host']).copy()
    df_clean['Port'] = df_clean['Port'].astype(int)
    heatmap_data = df_clean[['Host', 'Port']].drop_duplicates().pivot_table(index='Port', columns='Host', aggfunc=lambda x: 1, fill_value=0)
    img_uri = None
    if not heatmap_data.empty:
        cmap = LinearSegmentedColormap.from_list("custom_cmap", ['#f2f2f2', '#6aa9dc'], N=256)
        plt.figure(figsize=(max(10, len(heatmap_data.columns) * 0.4), 6))
        sns.heatmap(heatmap_data, annot=False, fmt='d', cmap=cmap, cbar=False, linewidths=0.5, linecolor='black')
        plt.title('Port Enumeration')
        plt.xlabel('Host IP')
        plt.ylabel('Port Number')
        plt.xticks(rotation=90)
        img = BytesIO()
        plt.tight_layout()
        plt.savefig(img, format='png')
        plt.close()
        img.seek(0)
        img_uri = base64.b64encode(img.read()).decode('utf-8')
    return df_clean, img_uri

def process_os_enumeration(df):
    df_os = df[df['Name'].str.strip() == 'OS Identification'].copy()
    def extract_os(text):
        lines = str(text).splitlines()
        for line in lines:
            if "Remote operating system :" in line:
                return line.split("Remote operating system :", 1)[1].strip()
            if "The remote host is running" in line:
                return line.split("The remote host is running", 1)[1].strip()
        return None
    df_os = df_os[['Host', 'Plugin Output']].dropna()
    df_os['OS Name'] = df_os['Plugin Output'].apply(extract_os)
    df_os = df_os.dropna(subset=['OS Name'])[['Host', 'OS Name']]
    os_counts = df_os['OS Name'].value_counts().sort_values(ascending=True)
    img_uri = None
    if not os_counts.empty:
        colors = list(mcolors.TABLEAU_COLORS.values()) + list(mcolors.CSS4_COLORS.values())
        chosen_colors = colors[:len(os_counts)]
        plt.figure(figsize=(12, max(3, len(os_counts) * 0.6)))
        bars = plt.barh(os_counts.index, os_counts.values, color=chosen_colors)
        for i, (val, name) in enumerate(zip(os_counts.values, os_counts.index)):
            plt.text(val + 0.1, i, str(val), va='center', fontsize=9)
        plt.xlabel('Number of Hosts')
        plt.ylabel('Operating System')
        plt.title('Operating System Enumeration')
        plt.grid(axis='x', linestyle='--', linewidth=0.5, alpha=0.7)
        plt.tight_layout()
        img = BytesIO()
        plt.savefig(img, format='png')
        plt.close()
        img.seek(0)
        img_uri = base64.b64encode(img.read()).decode('utf-8')
    return df_os, img_uri

# ------------------- Routes ------------------- #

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
    df_raw_vuln = pd.read_csv(vuln_file)
    df_raw_port = pd.read_csv(port_file)
    df_os_enum, _ = process_os_enumeration(df_raw_vuln)

    memory_store[download_id] = {
        'company': safe_company,
        'vuln': df_raw_vuln,
        'port': df_raw_port,
        'os_enum': df_os_enum
    }

    return redirect(url_for('generate_report', download_id=download_id))

@app.route('/generate-report/<download_id>', methods=['GET', 'POST'])
def generate_report(download_id):
    if download_id not in memory_store:
        return "Session expired", 400

    df_vuln = memory_store[download_id]['vuln']
    df_port = memory_store[download_id]['port']
    df_os_enum = memory_store[download_id]['os_enum']
    company = memory_store[download_id]['company']

    _, vuln_heatmap_uri = process_vulnerability_data(df_vuln)
    _, port_heatmap_uri = process_port_data(df_port)
    _, os_enum_uri = process_os_enumeration(df_vuln)

    return render_template(
        'table.html',
        vuln_column_names=list(df_vuln.columns),
        vuln_row_data=df_vuln.values.tolist(),
        port_column_names=list(df_port.columns),
        port_row_data=df_port.values.tolist(),
        os_enum_column_names=list(df_os_enum.columns),
        os_enum_row_data=df_os_enum.values.tolist(),
        download_id=download_id,
        company=company,
        vuln_heatmap_uri=vuln_heatmap_uri,
        port_heatmap_uri=port_heatmap_uri,
        os_enum_uri=os_enum_uri,
        service_enum_uri=None
    )

if __name__ == '__main__':
    app.run(debug=True)
