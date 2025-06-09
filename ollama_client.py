import requests
from typing import Dict, Tuple, List
import pandas as pd
import time

class OllamaClient:
    def __init__(self, base_url: str = "http://localhost:11434", batch_size: int = 5, debug: bool = False):
        self.base_url = base_url
        self.batch_size = batch_size
        self.debug = debug
        self.valid_categories = [
            'Information Disclosure', 'Improper Configuration', 
            'Access Control Issues', 'Weak Authentication',
            'Insecure Protocols', 'Man-in-the-Middle',
            'Unpatched Vulnerabilities', 'Exposure of Management Interfaces',
            'Network Segmentation Failures', 'Denial of Service'
        ]

        self.valid_root_causes = [
            'Verbose configurations', 'Weak SSL/TLS', 'Missing auth checks',
            'Default creds', 'Use of FTP/Telnet', 'Cert issues',
            'Missing patches', 'Publicly exposed services', 'Flat network',
            'Lack of rate limiting'
        ]

    def _post_with_retry(self, payload: dict, max_retries: int = 3, timeout: int = 180):
        for attempt in range(1, max_retries + 1):
            try:
                response = requests.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                    timeout=timeout
                )
                if response.status_code == 200:
                    return response
                else:
                    print(f"[Attempt {attempt}] Status code: {response.status_code}")
            except requests.exceptions.Timeout:
                print(f"[Attempt {attempt}] Timeout during Ollama request.")
            except Exception as e:
                print(f"[Attempt {attempt}] General error: {e}")
            time.sleep(2)
        return None

    def _build_prompt(self, name: str, description: str) -> str:
        return f"""You are a cybersecurity expert analyzing vulnerabilities. Based on the following vulnerability details, classify it into the most appropriate category and identify its root cause.

Vulnerability Details:
Name: {name}
Description: {description}

Available Categories (choose one):
{chr(10).join(f'- {cat}' for cat in self.valid_categories)}

Available Root Causes (choose one):
{chr(10).join(f'- {cause}' for cause in self.valid_root_causes)}

Analyze the vulnerability carefully and respond ONLY in this exact format:
Category: [most appropriate category]
Root Cause: [most appropriate root cause]"""

    def _build_unique_vuln_prompt(self, unique_vulns: List[Dict]) -> str:
        vuln_details = "\n\n".join(
            f"Vulnerability {i+1}:\nName: {v['name']}\nDescription: {v['description']}"
            for i, v in enumerate(unique_vulns)
        )

        return f"""You are a cybersecurity expert analyzing vulnerabilities. Classify each unique vulnerability into the most appropriate category and identify its root cause.

{vuln_details}

Available Categories (choose one for each vulnerability):
{chr(10).join(f'- {cat}' for cat in self.valid_categories)}

Available Root Causes (choose one for each vulnerability):
{chr(10).join(f'- {cause}' for cause in self.valid_root_causes)}

Analyze each vulnerability carefully and respond in this EXACT format for each vulnerability:
Vulnerability 1:
Category: [category]
Root Cause: [root cause]

Vulnerability 2:
Category: [category]
Root Cause: [root cause]

And so on for each vulnerability. Number them exactly as shown above."""

    def get_unique_vulnerability_classifications(self, df: pd.DataFrame) -> Dict[str, Dict[str, str]]:
        unique_vulns = df[['Name', 'Description']].drop_duplicates()

        vuln_list = []
        for _, row in unique_vulns.iterrows():
            vuln_list.append({
                'name': str(row['Name']).lower(),
                'description': str(row['Description']).lower()
            })

        classifications = {}
        for i in range(0, len(vuln_list), self.batch_size):
            batch = vuln_list[i:i + self.batch_size]

            print(f"\n🧪 Processing batch {i // self.batch_size + 1} with {len(batch)} items:")
            for idx, vuln in enumerate(batch):
                print(f"  Batch[{idx}]: {vuln['name']} | {vuln['description']}")

            payload = {
                "model": "mistral:latest",
                "prompt": self._build_unique_vuln_prompt(batch),
                "stream": False,
                "temperature": 0.1
            }
            response = self._post_with_retry(payload)

            if response:
                result = response.json()
                response_text = result['response'].strip()

                if self.debug:
                    print("\n🔍 Ollama response:")
                    print(response_text)

                current_vuln_idx = None
                category = None
                root_cause = None

                for line in response_text.split('\n'):
                    line = line.strip()
                    if line.startswith('Vulnerability'):
                        if (
                            category and root_cause and current_vuln_idx is not None
                            and 0 <= current_vuln_idx < len(batch)
                        ):
                            vuln = batch[current_vuln_idx]
                            vuln_key = f"{vuln['name']}|{vuln['description']}"
                            classifications[vuln_key] = {
                                'Attack_Type': category,
                                'Root_Cause': root_cause
                            }
                        try:
                            idx = int(line.split()[1].rstrip(':')) - 1
                            if 0 <= idx < len(batch):
                                current_vuln_idx = idx
                                print(f"✅ Matched Vulnerability {idx + 1} → batch[{idx}]")
                            else:
                                print(f"⚠️  Skipped Vulnerability {idx + 1} → index out of bounds")
                                current_vuln_idx = None
                        except:
                            print(f"❌ Failed to parse index from line: {line}")
                            current_vuln_idx = None

                        category = None
                        root_cause = None

                    elif line.startswith('Category:'):
                        category = line.replace('Category:', '').strip()
                        if category not in self.valid_categories:
                            print(f"⚠️ Invalid category: {category}")
                            category = 'Other'

                    elif line.startswith('Root Cause:'):
                        root_cause = line.replace('Root Cause:', '').strip()
                        if root_cause not in self.valid_root_causes:
                            print(f"⚠️ Invalid root cause: {root_cause}")
                            root_cause = 'Unknown'

                if (
                    category and root_cause and current_vuln_idx is not None
                    and 0 <= current_vuln_idx < len(batch)
                ):
                    vuln = batch[current_vuln_idx]
                    vuln_key = f"{vuln['name']}|{vuln['description']}"
                    classifications[vuln_key] = {
                        'Attack_Type': category,
                        'Root_Cause': root_cause
                    }
            else:
                print("❌ All retry attempts failed. Assigning default classifications.")
                for vuln in batch:
                    vuln_key = f"{vuln['name']}|{vuln['description']}"
                    classifications[vuln_key] = {
                        'Attack_Type': 'Other',
                        'Root_Cause': 'Unknown'
                    }

        return classifications

    def classify_vulnerabilities_batch(self, df: pd.DataFrame) -> pd.DataFrame:
        vuln_classifications = self.get_unique_vulnerability_classifications(df)

        results = []
        for _, row in df.iterrows():
            vuln_key = f"{str(row['Name']).lower()}|{str(row['Description']).lower()}"
            classification = vuln_classifications.get(vuln_key, {
                'Attack_Type': 'Other',
                'Root_Cause': 'Unknown'
            })
            results.append(classification)

        return pd.DataFrame(results)

    def classify_vulnerability(self, name: str, description: str) -> Tuple[str, str]:
        payload = {
            "model": "mistral:latest",
            "prompt": self._build_prompt(name, description),
            "stream": False,
            "temperature": 0.1
        }
        response = self._post_with_retry(payload)

        if response:
            result = response.json()
            response_text = result['response'].strip()
            if self.debug:
                print("=== Single Ollama Response ===")
                print(response_text)

            try:
                lines = [line for line in response_text.split('\n') if line.strip()]
                category_line = next(line for line in lines if line.startswith('Category:'))
                root_cause_line = next(line for line in lines if line.startswith('Root Cause:'))

                category = category_line.replace('Category:', '').strip()
                root_cause = root_cause_line.replace('Root Cause:', '').strip()

                if category not in self.valid_categories:
                    print(f"Invalid category received: {category}")
                    category = 'Other'
                if root_cause not in self.valid_root_causes:
                    print(f"Invalid root cause received: {root_cause}")
                    root_cause = 'Unknown'

                return category, root_cause

            except Exception as e:
                print(f"Error parsing Ollama response: {e}")
                print(f"Response text: {response_text}")

        return 'Other', 'Unknown'
