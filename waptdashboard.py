import os
import json
import xml.etree.ElementTree as ET
from flask import render_template, session
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
from io import BytesIO
import base64

def extract_http_headers(response_text):
    response_text = response_text.replace('\r\n', '\n')
    header_part = response_text.split('\n\n', 1)[0]
    return header_part.strip()

def extract_all_keys(data, prefix=''):
    keys = set()
    if isinstance(data, dict):
        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else key
            keys.add(full_key)
            keys.update(extract_all_keys(value, full_key))
    elif isinstance(data, list):
        for item in data:
            keys.update(extract_all_keys(item, prefix))
    return keys

def extract_zap_alerts(json_data):
    extracted = []
    sites = json_data.get("site", []) if isinstance(json_data, dict) else []
    for site in sites:
        host = site.get("@host", "N/A")
        port = site.get("@port", "N/A")
        ssl = site.get("@ssl", "false")
        base_url = site.get("@name", "N/A")

        for alert in site.get("alerts", []):
            alert_name = alert.get("alert", "N/A")
            desc = alert.get("desc", "N/A")
            solution = alert.get("solution", "N/A")
            risk = alert.get("riskdesc", "N/A")
            reference = alert.get("reference", "N/A")

            for instance in alert.get("instances", []):
                extracted.append({
                    "host": host,
                    "port": port,
                    "ssl": ssl,
                    "base_url": base_url,
                    "alert": alert_name,
                    "risk": risk,
                    "description": desc,
                    "evidence": instance.get("evidence", "N/A"),
                    "solution": solution,
                    "reference": reference,
                    "method": instance.get("method", "N/A"),
                    "uri": instance.get("uri", "N/A"),
                    "request_header": instance.get("request-header", "N/A"),
                    "response_header": instance.get("response-header", "N/A"),
                })
    print(f"✅ Extracted {len(extracted)} ZAP alert instances")
    return extracted

def render_combined_view(vulnerabilities=None):
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))

        # === Extract Likelihood & Impact from session/form ===
        likelihood = session.get('likelihood', 'Medium')
        impact = session.get('impact', 'Medium')

        # === XML Parsing ===
        xml_path = os.path.join(base_dir, 'static', 'test2.xml')
        tree = ET.parse(xml_path)
        root = tree.getroot()
        issues = []
        for issue in root.findall('issue'):
            request = issue.find('./requestresponse/request')
            response = issue.find('./requestresponse/response')
            issues.append({
                'name': issue.findtext('name', default='N/A'),
                'severity': issue.findtext('severity', default='N/A'),
                'confidence': issue.findtext('confidence', default='N/A'),
                'host': issue.findtext('host', default='N/A'),
                'path': issue.findtext('path', default='N/A'),
                'location': issue.findtext('location', default='N/A'),
                'description': issue.findtext('issueBackground', default='No description provided.'),
                'issueDetail': issue.findtext('issueDetail', default='No technical detail provided.'),
                'solution': issue.findtext('remediationBackground', default='No solution provided.'),
                'reference': issue.findtext('references', default='No reference provided.'),
                'request': request.text.strip() if request is not None and request.text else '[No request]',
                'response': extract_http_headers(response.text) if response is not None and response.text else '[No response]',
            })

        # === JSON Parsing (ZAP) ===
        json_path = os.path.join(base_dir, 'static', '2025-07-10-ZAP-Report-esecurityaudit.com.json')
        try:
            with open(json_path, 'r', encoding='utf-8') as jf:
                json_data = json.load(jf)
        except FileNotFoundError:
            json_data = {'error': 'JSON file not found.'}
        except json.JSONDecodeError as e:
            json_data = {'error': f'JSON decode error: {e}'}

        json_keys = list(extract_all_keys(json_data))
        zap_alerts = extract_zap_alerts(json_data)

        # === Dynamic Risk Heatmap ===
        valid_levels = ["Low", "Medium", "High"]
        if likelihood not in valid_levels: likelihood = "Medium"
        if impact not in valid_levels: impact = "Medium"

        matrix = pd.DataFrame(0, index=["High", "Medium", "Low"], columns=["Low", "Medium", "High"])
        matrix.loc[likelihood, impact] = 1

        # ✅ Corrected label indexing
        labels = [["" for _ in range(3)] for _ in range(3)]
        row_idx = ["High", "Medium", "Low"].index(likelihood)
        col_idx = ["Low", "Medium", "High"].index(impact)
        labels[row_idx][col_idx] = "X"

        color_matrix = [
            ['#e67e22', '#ff0000', '#ff0000'],
            ['#3498db', '#e67e22', '#ff0000'],
            ['#3498db', '#3498db', '#e67e22']
        ]

        plt.figure(figsize=(6, 5))
        ax = sns.heatmap(
            matrix, annot=labels, fmt='',
            annot_kws={"size": 60, "weight": "bold", "color": "Black"},
            cbar=False, linewidths=1.5, linecolor='white',
            xticklabels=['Low', 'Medium', 'High'],
            yticklabels=['High', 'Medium', 'Low'],
            mask=None  # ✅ Removed masking to allow full cell display
        )

        # Draw color cells manually
        for i in range(3):
            for j in range(3):
                ax.add_patch(plt.Rectangle((j, i), 1, 1,
                                           facecolor=color_matrix[i][j],
                                           edgecolor='white', linewidth=1.5))

        plt.title(f'Risk Rating: {likelihood} Likelihood x {impact} Impact', fontsize=12, weight='bold', loc='left', pad=15)
        ax.set_xlabel('Impact Risk', fontsize=11, weight='bold', labelpad=10)
        ax.set_ylabel('Likelihood Risk', fontsize=11, weight='bold', labelpad=10)
        ax.tick_params(axis='both', labelsize=10)

        plt.tight_layout()
        buf = BytesIO()
        plt.savefig(buf, format="png", dpi=300)
        buf.seek(0)
        graph_base64 = base64.b64encode(buf.read()).decode('utf-8')
        plt.close()

        # === OWASP Mapping (Existing Logic) ===
        if vulnerabilities is None or not vulnerabilities:
            vulnerabilities = session.get('vulnerabilities', [])

        owasp_top_10 = {
            "A01:2021 – Broken Access Control": [],
            "A02:2021 – Cryptographic Failures": [],
            "A03:2021 – Injection": [],
            "A04:2021 – Insecure Design": [],
            "A05:2021 – Security Misconfiguration": [],
            "A06:2021 – Vulnerable and Outdated Components": [],
            "A07:2021 – Identification and Authentication Failures": [],
            "A08:2021 – Software and Data Integrity Failures": [],
            "A09:2021 – Security Logging and Monitoring Failures": [],
            "A10:2021 – Server-Side Request Forgery (SSRF)": [],
        }

        severity_prefix = {"Critical": "C", "High": "H", "Medium": "M", "Low": "L"}
        severity_counters = { "Critical": 0, "High": 0, "Medium": 0, "Low": 0 }

        for vuln in vulnerabilities:
            sev = vuln["severity"]
            prefix = severity_prefix.get(sev, "U")
            severity_counters[sev] += 1
            vuln_id = f"{prefix}{severity_counters[sev]}"
            owasp_top_10[vuln["owasp"]].append(vuln_id)

        owasp_results = []
        for category, refs in owasp_top_10.items():
            status = f"FAILED (refer {', '.join(refs)})" if refs else "PASSED"
            color = "red" if refs else "green"
            owasp_results.append({"category": category, "status": status, "color": color})

        return render_template(
            'wapt_dashboard.html',
            issues=issues,
            json_data=json_data,
            json_keys=json_keys,
            json_summary=zap_alerts,
            graph_base64=graph_base64,
            owasp_results=owasp_results
        )

    except ET.ParseError as e:
        return f"Error parsing XML: {e}"
    except FileNotFoundError:
        return "Error: XML file not found."
    except Exception as e:
        return f"Unexpected error: {e}"
