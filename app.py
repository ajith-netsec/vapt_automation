from flask import Flask, render_template, request
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from io import BytesIO
import base64
from matplotlib.colors import LinearSegmentedColormap
import time
import re 

app = Flask(__name__)

VULNERABILITY_MAPPINGS = {
    "keywords": {
        'default': {'Attack_Type': 'Information Disclosure', 'Root_Cause': 'Verbose configurations'},
        'sql': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Missing auth checks'},
        'xss': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Missing auth checks'},
        'rce': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Missing auth checks'},
        'command injection': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Input validation failure'},
        'unauthorized access': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Missing auth checks'},
        'open redirect': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Improper input handling'},
        'directory traversal': {'Attack_Type': 'Access Control Issues', 'Root_Cause': 'Path validation failure'},
        'weak password': {'Attack_Type': 'Weak Authentication', 'Root_Cause': 'Default creds'},
        'hardcoded': {'Attack_Type': 'Weak Authentication', 'Root_Cause': 'Credential storage flaw'},
        'credential': {'Attack_Type': 'Weak Authentication', 'Root_Cause': 'Credential management issue'},
        'default password': {'Attack_Type': 'Weak Authentication', 'Root_Cause': 'Default creds'},
        'ssl': {'Attack_Type': 'Insecure Protocols', 'Root_Cause': 'Weak SSL/TLS'},
        'tls': {'Attack_Type': 'Insecure Protocols', 'Root_Cause': 'Weak SSL/TLS'},
        'ftp': {'Attack_Type': 'Insecure Protocols', 'Root_Cause': 'Use of FTP/Telnet'},
        'telnet': {'Attack_Type': 'Insecure Protocols', 'Root_Cause': 'Use of FTP/Telnet'},
        'unencrypted': {'Attack_Type': 'Insecure Protocols', 'Root_Cause': 'Cleartext communication'},
        'certificate': {'Attack_Type': 'Man-in-the-Middle', 'Root_Cause': 'Cert issues'},
        'mitm': {'Attack_Type': 'Man-in-the-Middle', 'Root_Cause': 'Unvalidated certs'},
        'cve': {'Attack_Type': 'Unpatched Vulnerabilities', 'Root_Cause': 'Missing patches'},
        'patch': {'Attack_Type': 'Unpatched Vulnerabilities', 'Root_Cause': 'Missing patches'},
        'outdated': {'Attack_Type': 'Unpatched Vulnerabilities', 'Root_Cause': 'Old software version'},
        'exposed': {'Attack_Type': 'Exposure of Management Interfaces', 'Root_Cause': 'Publicly exposed services'},
        'admin panel': {'Attack_Type': 'Exposure of Management Interfaces', 'Root_Cause': 'Admin interface exposed'},
        'rdp': {'Attack_Type': 'Exposure of Management Interfaces', 'Root_Cause': 'Remote desktop exposed'},
        'ssh': {'Attack_Type': 'Exposure of Management Interfaces', 'Root_Cause': 'SSH exposed'},
        'network': {'Attack_Type': 'Network Segmentation Failures', 'Root_Cause': 'Flat network'},
        'vlan': {'Attack_Type': 'Network Segmentation Failures', 'Root_Cause': 'Improper VLAN setup'},
        'segmentation': {'Attack_Type': 'Network Segmentation Failures', 'Root_Cause': 'No separation between zones'},
        'dos': {'Attack_Type': 'Denial of Service', 'Root_Cause': 'Lack of rate limiting'},
        'denial of service': {'Attack_Type': 'Denial of Service', 'Root_Cause': 'Resource exhaustion'},
        'stack trace': {'Attack_Type': 'Information Disclosure', 'Root_Cause': 'Error leakage'},
        'server banner': {'Attack_Type': 'Information Disclosure', 'Root_Cause': 'Verbose configurations'}
    },
    "regex": [
        {
            "pattern": re.compile(r'\b(version|installed version|prior to|before)\s*(<|less than|v?[\d\.]+)', re.I),
            "classification": {'Attack_Type': 'Unpatched Vulnerabilities', 'Root_Cause': 'Old software version'}
        }
    ]
}

def get_vulnerability_classification(name, description):
    text = f"{str(name).lower()} {str(description).lower()}"

    # Keyword-based matching
    for key, classification in VULNERABILITY_MAPPINGS["keywords"].items():
        if key in text:
            return classification

    # Regex-based matching
    for rule in VULNERABILITY_MAPPINGS["regex"]:
        if rule["pattern"].search(text):
            return rule["classification"]

    # Default fallback
    return VULNERABILITY_MAPPINGS["keywords"]['default']

def generate_attack_type_graph(df):
    counts = df['Attack_Type'].value_counts()
    plt.figure(figsize=(8, 6))
    bars = plt.bar(counts.index, counts.values, color='#3b82f6')
    plt.title("Attack Type Distribution")
    plt.xticks(rotation=45, ha='right')
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2, height, f'{int(height)}', ha='center', va='bottom')
    plt.tight_layout()
    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=300)
    plt.close()
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_attack_root_matrix(df):
    if df.empty or 'Attack_Type' not in df.columns or 'Root_Cause' not in df.columns:
        return None

    pivot = df.groupby(['Attack_Type', 'Root_Cause']).size().unstack(fill_value=0)

    fig, ax = plt.subplots(figsize=(12, 6))
    pivot.plot(
        kind='bar',
        stacked=True,
        colormap='Set3',
        edgecolor='black',
        alpha=0.9,
        ax=ax
    )

    plt.title('Attack Type vs Root Cause', fontsize=14, weight='bold', pad=15)
    plt.xlabel('Attack Type', fontsize=12)
    plt.ylabel('No. of Vulnerabilities', fontsize=12)
    plt.xticks(rotation=30, ha='right', fontsize=10)
    plt.yticks(fontsize=10)
    plt.legend(title='Root_Cause', bbox_to_anchor=(1.02, 1), loc='upper left', fontsize=9, title_fontsize=10)
    plt.tight_layout()

    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=300)
    plt.close()
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_risk_breakdown_chart(df):
    risks = ['Critical', 'High', 'Medium', 'Low']
    df = df[df['Risk'].isin(risks)]
    counts = df['Risk'].value_counts().reindex(risks, fill_value=0)

    # Sleek, modern colors
    colors = {
        'Critical': '#ef4444',  # Red
        'High': '#f97316',      # Orange
        'Medium': '#3b82f6',    # Blue
        'Low': '#10b981'        # Green
    }

    fig, ax = plt.subplots(figsize=(6.5, 6.5))
    explode = [0.08, 0.06, 0.03, 0.01]  # Emphasis on critical/high

    wedges, texts, autotexts = ax.pie(
        counts,
        labels=[f"{risk} ({count})" for risk, count in counts.items()],
        autopct='%1.1f%%',
        startangle=140,
        explode=explode,
        shadow=False,  # 🔹 NO shadow
        colors=[colors[risk] for risk in counts.index],
        wedgeprops={'edgecolor': 'white', 'linewidth': 2},
        textprops={'fontsize': 10}
    )

    plt.setp(autotexts, size=11, weight='bold', color='black')
    plt.setp(texts, size=11)

    ax.set_title("Risk Breakdown", fontsize=16, weight='bold', pad=20)
    plt.tight_layout()

    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=300)
    plt.close()
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_vulnerability_heatmap(df):
    valid_risks = ['Critical', 'High', 'Medium', 'Low']
    df.columns = df.columns.str.strip().str.replace(" ", "_")
    df = df.rename(columns={"Risk_Factor": "Risk"})

    if "Risk" not in df.columns or "Host" not in df.columns:
        return df, None

    df_clean = df[df["Risk"].isin(valid_risks)].dropna(subset=["Host"]).copy()
    df_clean["Risk"] = pd.Categorical(df_clean["Risk"], categories=valid_risks, ordered=True)
    if df_clean.empty:
        return df_clean, None

    pivot = df_clean.groupby(["Host", "Risk"], observed=True).size().unstack(fill_value=0)
    pivot = pivot.reindex(columns=valid_risks, fill_value=0)
    severity_weights = pd.Series({"Critical": 4, "High": 3, "Medium": 2, "Low": 1})
    weighted_scores = pivot.dot(severity_weights)
    pivot = pivot.loc[weighted_scores.sort_values(ascending=False).index]

    img_uri = None
    try:
        plt.figure(figsize=(10, min(6, max(4, len(pivot) * 0.4))))
        cmap = LinearSegmentedColormap.from_list("custom_red", ['#ffffff', '#fee2e2', '#fecaca', '#ef4444', '#dc2626', '#991b1b'], N=100)
        sns.heatmap(pivot, annot=True, fmt='d', cmap=cmap, linewidths=1, linecolor='white', annot_kws={"weight": "bold", "fontsize": 10}, cbar_kws={"label": "Number of Vulnerabilities"})
        plt.xlabel('Risk Level', fontsize=10, weight='bold')
        plt.ylabel('Host', fontsize=10, weight='bold')
        plt.xticks(fontsize=9, weight='bold')
        plt.yticks(fontsize=9, weight='bold')
        plt.tight_layout()
        img = BytesIO()
        plt.savefig(img, format='png', bbox_inches='tight', dpi=300)
        plt.close()
        img.seek(0)
        img_uri = base64.b64encode(img.read()).decode('utf-8')
    except Exception as e:
        print("Error during heatmap generation:", e)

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

@app.route('/')
def index():
    return render_template('upload.html')

@app.route('/process-files', methods=['POST'])
def process_files():
    vuln_file = request.files.get('vuln_file')
    company = request.form.get('company', '').strip()
    vapt_type = request.form.get('vapt_type', '').strip().lower()
    if not vuln_file or not company:
        return "Missing input", 400

    df = pd.read_csv(vuln_file)
    df.columns = df.columns.str.strip().str.replace(" ", "_")
    df = df.rename(columns={"Risk_Factor": "Risk"})

    if vapt_type == "internal" and "Name" in df.columns:
        df = df[~df["Name"].isin([
            "SSL Certificate Cannot Be Trusted",
            "SSL Self-Signed Certificate",
            "SSL Certificate with Wrong Hostname"
        ])]

    df = df.drop_duplicates(subset=['Risk', 'Host', 'Name', 'Synopsis', 'Description'])
    df[['Attack_Type', 'Root_Cause']] = df.apply(
        lambda row: pd.Series(get_vulnerability_classification(row['Name'], row['Description'])), axis=1
    )

    df_cleaned = df[df['Risk'].isin(['Critical', 'High', 'Medium', 'Low'])].dropna(subset=['Host'])
     # ✅ Now get cleaned df and heatmap_uri
    df_cleaned, heatmap_uri = generate_vulnerability_heatmap(df)

    return render_template('dashboard.html',
        heatmap_uri=heatmap_uri,
        risk_breakdown_uri=generate_risk_breakdown_chart(df_cleaned),
        attack_type_uri=generate_attack_type_graph(df_cleaned),
        attack_root_uri=generate_attack_root_matrix(df_cleaned),
        column_names=df_cleaned.columns.tolist(),
        row_data=df_cleaned.values.tolist(),
        company=company,
        critical_count=int(df_cleaned['Risk'].value_counts().get('Critical', 0)),
        high_count=int(df_cleaned['Risk'].value_counts().get('High', 0)),
        medium_count=int(df_cleaned['Risk'].value_counts().get('Medium', 0)),
        low_count=int(df_cleaned['Risk'].value_counts().get('Low', 0))
    )

if __name__ == '__main__':
    app.run(debug=True)
