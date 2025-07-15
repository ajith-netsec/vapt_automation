import os
import json
import xml.etree.ElementTree as ET
from flask import render_template

def extract_http_headers(response_text):
    """
    Extract only the HTTP headers from a full HTTP response text.
    """
    response_text = response_text.replace('\r\n', '\n')  # Normalize line endings
    header_part = response_text.split('\n\n', 1)[0]      # Split at the first blank line
    return header_part.strip()

def extract_all_keys(data, prefix=''):
    """
    Recursively extract all nested keys from a JSON object or list.
    """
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
    """
    Extract selected fields from each alert instance in ZAP JSON structure.
    """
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

def render_combined_view():
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))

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
                'description': issue.findtext('issueDetail', default='No description provided.'),
                'solution': issue.findtext('remediationBackground', default='No solution provided.'),
                'request': request.text.strip() if request is not None and request.text else '[No request]',
                'response': extract_http_headers(response.text) if response is not None and response.text else '[No response]',
            })

        # === JSON Parsing ===
        json_path = os.path.join(base_dir, 'static', '2025-07-10-ZAP-Report-esecurityaudit.com.json')
        try:
            with open(json_path, 'r', encoding='utf-8') as jf:
                json_data = json.load(jf)
        except FileNotFoundError:
            json_data = {'error': 'JSON file not found.'}
        except json.JSONDecodeError as e:
            json_data = {'error': f'JSON decode error: {e}'}

        # === Extract Details from JSON ===
        json_keys = list(extract_all_keys(json_data))
        zap_alerts = extract_zap_alerts(json_data)

        # === Render Template ===
        return render_template(
            'wapt_dashboard.html',
            issues=issues,
            json_data=json_data,
            json_keys=json_keys,
            json_summary=zap_alerts
        )

    except ET.ParseError as e:
        return f"Error parsing XML: {e}"
    except FileNotFoundError:
        return "Error: XML file not found."
    except Exception as e:
        return f"Unexpected error: {e}"
