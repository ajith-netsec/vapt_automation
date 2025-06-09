from flask import Flask, render_template, request
import uuid
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from io import BytesIO
import base64
from matplotlib.colors import LinearSegmentedColormap
from ollama_client import OllamaClient
import time

app = Flask(__name__)
ollama = OllamaClient(batch_size=1)  # Reduced batch size for Mistral stability

def classify_vulnerability(row):
    name = str(row.get('Name', '')).lower()
    desc = str(row.get('Description', '')).lower()
    category, root_cause = ollama.classify_vulnerability(name, desc)
    return pd.Series([category, root_cause])

def generate_attack_type_graph(df):
    if df.empty or 'Attack_Type' not in df.columns:
        return None

    attack_counts = df['Attack_Type'].value_counts()
    plt.figure(figsize=(8, 6))
    bars = plt.bar(range(len(attack_counts)), attack_counts.values, color='#3b82f6', alpha=0.8)
    plt.xlabel('Attack Type', fontsize=10, weight='bold')
    plt.ylabel('Number of Findings', fontsize=10, weight='bold')
    plt.xticks(range(len(attack_counts)), attack_counts.index, rotation=45, ha='right', fontsize=9, weight='bold')
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height, f'{int(height)}', ha='center', va='bottom', fontsize=9, weight='bold')
    plt.grid(axis='y', linestyle='--', alpha=0.3)
    plt.tight_layout()
    img = BytesIO()
    plt.savefig(img, format='png', bbox_inches='tight', dpi=300)
    plt.close()
    img.seek(0)
    return base64.b64encode(img.read()).decode('utf-8')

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

def generate_risk_breakdown_chart(df_vuln):
    valid_risks = ['Critical', 'High', 'Medium', 'Low']
    df_vuln = df_vuln[df_vuln['Risk'].isin(valid_risks)]
    severity_counts = df_vuln['Risk'].value_counts().reindex(valid_risks, fill_value=0)
    colors = {'Critical': '#dc2626', 'High': '#ea580c', 'Medium': '#2563eb', 'Low': '#16a34a'}
    plt.figure(figsize=(8, 6))
    wedges, texts, autotexts = plt.pie(
        severity_counts,
        labels=[f"{label}\n({count})" for label, count in severity_counts.items()],
        autopct='%1.1f%%',
        startangle=90,
        colors=[colors[risk] for risk in severity_counts.index],
        wedgeprops={'linewidth': 2, 'edgecolor': 'white'},
        textprops={'fontsize': 10, 'weight': 'bold'}
    )
    plt.setp(autotexts, size=9, weight='bold')
    plt.setp(texts, size=10)
    plt.legend(wedges, [f"{label} ({count})" for label, count in severity_counts.items()], title="Risk Levels", loc="center left", bbox_to_anchor=(1, 0, 0.5, 1), fontsize=9)
    plt.tight_layout()
    img_buf = BytesIO()
    plt.savefig(img_buf, format='png', bbox_inches='tight', dpi=300)
    plt.close()
    img_buf.seek(0)
    return base64.b64encode(img_buf.read()).decode('utf-8')

def process_vulnerabilities(df_vuln):
    start_time = time.time()
    print(f"Total vulnerabilities: {len(df_vuln)}")
    print(f"Unique vulnerabilities: {len(df_vuln[['Name', 'Description']].drop_duplicates())}")
    classifications = ollama.get_unique_vulnerability_classifications(df_vuln)
    results = []
    for _, row in df_vuln.iterrows():
        key = f"{str(row['Name']).lower()}|{str(row['Description']).lower()}"
        classification = classifications.get(key, {'Attack_Type': 'Other', 'Root_Cause': 'Unknown'})
        results.append(classification)
    df_vuln['Attack_Type'] = [r['Attack_Type'] for r in results]
    df_vuln['Root_Cause'] = [r['Root_Cause'] for r in results]
    print(f"Classification completed in {time.time() - start_time:.2f} seconds")
    return df_vuln

@app.route('/', methods=['GET'])
def index():
    return render_template('upload.html')

@app.route('/process-files', methods=['POST'])
def process_files():
    vuln_file = request.files.get('vuln_file')
    port_file = request.files.get('port_file')
    company = request.form.get('company', '').strip()
    vapt_type = request.form.get('vapt_type', '').strip().lower()

    if not vuln_file or not company:
        return "Missing vulnerability file or company name", 400

    try:
        df_vuln = pd.read_csv(vuln_file)
    except Exception as e:
        return f"Error reading vulnerability CSV: {e}", 400

    df_vuln.columns = df_vuln.columns.str.strip().str.replace(" ", "_")
    df_vuln = df_vuln.rename(columns={"Risk_Factor": "Risk"})

    if vapt_type == "internal" and "Name" in df_vuln.columns:
        ssl_exclusions = {
            "SSL Certificate Cannot Be Trusted",
            "SSL Self-Signed Certificate",
            "SSL Certificate with Wrong Hostname"
        }
        df_vuln = df_vuln[~df_vuln["Name"].isin(ssl_exclusions)]

    dedup_columns = ['Risk', 'Host', 'Name', 'Synopsis', 'Description']
    df_vuln = df_vuln.drop_duplicates(subset=[col for col in dedup_columns if col in df_vuln.columns])
    df_vuln = process_vulnerabilities(df_vuln)
    risk_breakdown_uri = generate_risk_breakdown_chart(df_vuln.copy())
    df_cleaned, heatmap_uri = generate_vulnerability_heatmap(df_vuln)
    attack_type_uri = generate_attack_type_graph(df_cleaned)

    risk_counts = df_cleaned['Risk'].value_counts()
    critical_count = int(risk_counts.get('Critical', 0))
    high_count = int(risk_counts.get('High', 0))
    medium_count = int(risk_counts.get('Medium', 0))
    low_count = int(risk_counts.get('Low', 0))

    hidden_cols = {"Plugin_ID", "CVE", "CVSS_v2.0_Base_Score"}
    display_columns = [col for col in df_cleaned.columns if col not in hidden_cols]
    if 'Risk' in display_columns:
        display_columns = ['Risk'] + [col for col in display_columns if col != 'Risk']
    display_data = df_cleaned[display_columns]

    return render_template('dashboard.html',
        heatmap_uri=heatmap_uri,
        risk_breakdown_uri=risk_breakdown_uri,
        attack_type_uri=attack_type_uri,
        column_names=display_columns,
        row_data=display_data.values.tolist(),
        company=company,
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count
    )

if __name__ == '__main__':
    app.run(debug=True)
