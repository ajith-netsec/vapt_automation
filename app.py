from flask import Flask, render_template, request, redirect
import uuid
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from io import BytesIO
import base64
from matplotlib.colors import LinearSegmentedColormap
import matplotlib.colors as mcolors

app = Flask(__name__)

def generate_vulnerability_heatmap(df):
    valid_risks = ['Critical', 'High', 'Medium', 'Low']

    # Normalize column headers
    df.columns = df.columns.str.strip().str.replace(" ", "_")
    df = df.rename(columns={"Risk_Factor": "Risk"})

    # Validate required columns
    if "Risk" not in df.columns or "Host" not in df.columns:
        print("Missing 'Risk' or 'Host' in data.")
        return df, None

    # Filter valid risks
    df_clean = df[df["Risk"].isin(valid_risks)].copy()
    df_clean = df_clean.dropna(subset=["Host"])
    df_clean["Risk"] = pd.Categorical(df_clean["Risk"], categories=valid_risks, ordered=True)

    if df_clean.empty:
        print("No valid data after filtering by risk.")
        return df_clean, None

    # Pivot for heatmap
    pivot = df_clean.groupby(["Host", "Risk"], observed=True).size().unstack(fill_value=0)
    pivot = pivot.reindex(columns=valid_risks, fill_value=0)

    # Sort by weighted severity
    severity_weights = pd.Series({"Critical": 4, "High": 3, "Medium": 2, "Low": 1})
    weighted_scores = pivot.dot(severity_weights)
    pivot = pivot.loc[weighted_scores.sort_values(ascending=False).index]

    # Generate heatmap
    img_uri = None
    if not pivot.empty:
        try:
            plt.figure(figsize=(10, max(4, len(pivot) * 0.5)))
            sns.heatmap(
            pivot,
            annot=True,
            fmt='d',
            cmap='Reds',
            linewidths=0.5,
            linecolor='black',
            annot_kws={"weight": "bold", "fontsize": 10},  # bold numbers
        )
            plt.title('Risk Severity Distribution by Host',fontsize=20, pad=15)
            plt.xlabel('Risk Level',fontsize=10, weight='bold')
            plt.ylabel('Host',fontsize=10, weight='bold')
            plt.xticks(fontsize=9,weight='bold')
            plt.yticks(fontsize=9,weight='bold')
            plt.tight_layout()
            img = BytesIO()
            plt.savefig(img, format='png')
            plt.close()
            img.seek(0)
            img_uri = base64.b64encode(img.read()).decode('utf-8')
        except Exception as e:
            print("Error during heatmap generation:", e)

    return df_clean, img_uri

def generate_risk_breakdown_chart(df_vuln):
    """
    Generates a pie chart showing the total number of actionable vulnerabilities
    per severity level, excluding 'None' or missing values.
    """

    # Normalize column names
    df_vuln.columns = df_vuln.columns.str.strip().str.replace(" ", "_")
    df_vuln = df_vuln.rename(columns={"Risk_Factor": "Risk"})

    # Keep only defined risk levels
    valid_risks = ['Critical', 'High', 'Medium', 'Low']
    df_vuln = df_vuln[df_vuln['Risk'].isin(valid_risks)]

    # Count occurrences of each severity
    severity_counts = df_vuln['Risk'].value_counts().reindex(valid_risks, fill_value=0)

    # Plot pie chart
    colors = ['#DC2626', '#F97316', '#FBBF24', '#84CC16']  # Modern flat colors

    plt.figure(figsize=(6, 6))
    wedges, texts, autotexts = plt.pie(
    severity_counts,
    labels=[f"$\\bf{{{label}}}$" for label in severity_counts.index],
    autopct='%1.1f%%',
    startangle=140,
    colors=colors,
    wedgeprops={'linewidth': 1, 'edgecolor': 'white'},
    textprops={'color': 'black', 'fontsize': 12}
)

    plt.setp(autotexts, weight='bold')
    plt.title('Overall Risk Level Breakdown', fontsize=20, pad=20)
    plt.tight_layout()

    # Encode image
    img_buf = BytesIO()
    plt.savefig(img_buf, format='png')
    plt.close()
    img_buf.seek(0)
    return base64.b64encode(img_buf.read()).decode('utf-8')


@app.route('/', methods=['GET'])
def index():
    return render_template('upload.html')

@app.route('/process-files', methods=['POST'])
def process_files():
    vuln_file = request.files.get('vuln_file')
    port_file = request.files.get('port_file')  # not used yet
    company = request.form.get('company', '').strip()
    vapt_type = request.form.get('vapt_type', '').strip().lower()

    if not vuln_file or not company:
        return "Missing vulnerability file or company name", 400

    try:
        df_vuln = pd.read_csv(vuln_file)
    except Exception as e:
        return f"Error reading vulnerability CSV: {e}", 400

    # Normalize headers
    df_vuln.columns = df_vuln.columns.str.strip().str.replace(" ", "_")
    df_vuln = df_vuln.rename(columns={"Risk_Factor": "Risk"})

    
    # Filter SSL findings for internal scans
    if vapt_type == "internal" and "Name" in df_vuln.columns:
        ssl_exclusions = {
            "SSL Certificate Cannot Be Trusted",
            "SSL Self-Signed Certificate",
            "SSL Certificate with Wrong Hostname"
        }
        df_vuln = df_vuln[~df_vuln["Name"].isin(ssl_exclusions)]

    # Deduplicate and sort
    dedup_columns = ['Risk', 'Host', 'Name', 'Synopsis', 'Description']
    df_vuln = df_vuln.drop_duplicates(subset=[col for col in dedup_columns if col in df_vuln.columns])
    risk_breakdown_uri = generate_risk_breakdown_chart(df_vuln.copy())
    print(df_vuln['Risk'].value_counts(dropna=False))
    df_vuln = df_vuln.sort_values(by=['Risk', 'Name'] if 'Name' in df_vuln.columns else ['Risk'])

    # Generate heatmap
    df_cleaned, heatmap_uri = generate_vulnerability_heatmap(df_vuln)

    # Hide unwanted columns
    hidden_cols = {"Plugin_ID", "CVE", "CVSS_v2.0_Base_Score"}
    display_columns = [col for col in df_cleaned.columns if col not in hidden_cols]
    if 'Risk' in display_columns:
        display_columns = ['Risk'] + [col for col in display_columns if col != 'Risk']
    display_data = df_cleaned[display_columns]

    print("Breakdown image length:", len(risk_breakdown_uri))
    print("First 50 characters of breakdown URI:", risk_breakdown_uri[:50])

    return render_template('dashboard.html',
                           heatmap_uri=heatmap_uri,
                           risk_breakdown_uri=risk_breakdown_uri,
                           column_names=display_columns,
                           row_data=display_data.values.tolist(),
                           company=company)

if __name__ == '__main__':
    app.run(debug=True)
