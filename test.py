from flask import Flask, render_template_string
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import base64
from io import BytesIO
import random

app = Flask(__name__)

@app.route("/")
def show_visuals():
    # Generate synthetic dataset
    hosts = [f"10.0.0.{i}" for i in range(1, 21)]
    services = ['SSH', 'TLSv1.2', 'SMBv1', 'HTTP', 'HTTPS', 'FTP', 'RDP']
    ports = [22, 443, 445, 80, 443, 21, 3389]
    risks = ['Low', 'Medium', 'High', 'Critical']
    vulns = ['Weak Cipher', 'HSTS Missing', 'EternalBlue', 'Unpatched Software', 'Outdated Version']

    data = []
    for _ in range(200):
        host = random.choice(hosts)
        idx = random.randint(0, len(services) - 1)
        service = services[idx]
        port = ports[idx]
        vuln = random.choice(vulns)
        risk = random.choices(risks, weights=[1, 2, 3, 1])[0]
        data.append([host, port, service, vuln, risk])

    df = pd.DataFrame(data, columns=['Host', 'Port', 'Service', 'Vulnerability', 'Risk'])

    # --- Donut Chart ---
    combo = df.groupby(['Host', 'Service', 'Port']).size().reset_index(name='Count')
    combo['Label'] = combo['Host'] + '\n' + combo['Service'] + f' (Port ' + combo['Port'].astype(str) + ')'
    top_combos = combo.sort_values(by='Count', ascending=False).head(6)

    plt.figure(figsize=(6, 6))
    colors = sns.color_palette('Set2', len(top_combos))
    plt.pie(
        top_combos['Count'],
        labels=top_combos['Label'],
        autopct='%1.1f%%',
        startangle=90,
        colors=colors,
        wedgeprops=dict(width=0.4)
    )
    plt.title('Donut Chart: Top Host-Service-Port Vulnerability Combos')
    plt.axis('equal')
    donut_buf = BytesIO()
    plt.savefig(donut_buf, format='png', bbox_inches='tight')
    donut_buf.seek(0)
    donut_base64 = base64.b64encode(donut_buf.read()).decode('utf-8')
    plt.close()

    # --- Heatmap: Host vs Service ---
    heatmap_df = df.groupby(['Host', 'Service']).size().unstack(fill_value=0)
    plt.figure(figsize=(12, 8))
    sns.heatmap(heatmap_df, annot=True, fmt='d', cmap='YlOrRd', linewidths=.5)
    plt.title('Heatmap: Vulnerabilities by Host and Service')
    plt.ylabel('Host')
    plt.xlabel('Service')
    heatmap_buf = BytesIO()
    plt.savefig(heatmap_buf, format='png', bbox_inches='tight')
    heatmap_buf.seek(0)
    heatmap_base64 = base64.b64encode(heatmap_buf.read()).decode('utf-8')
    plt.close()

    # --- HTML Template ---
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Vulnerability Visuals</title>
        <style>
            body { font-family: Arial, sans-serif; padding: 20px; background-color: #f4f4f4; }
            h1, h2 { color: #333; }
            img { max-width: 100%; border: 1px solid #ccc; padding: 10px; background: #fff; margin-bottom: 40px; }
        </style>
    </head>
    <body>
        <h1>📊 Host-Service-Port Risk Visualizations</h1>

        <h2>🍩 Donut Chart — Top 6 Host → Service → Port</h2>
        <img src="data:image/png;base64,{{ donut }}">

        <h2>🔥 Heatmap — Vulnerability Count by Host and Service</h2>
        <img src="data:image/png;base64,{{ heatmap }}">
    </body>
    </html>
    """
    return render_template_string(html, donut=donut_base64, heatmap=heatmap_base64)

if __name__ == "__main__":
    app.run(debug=True)
