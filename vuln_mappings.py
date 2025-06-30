# vuln_mappings.py

import re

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
