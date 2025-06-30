from flask import Flask, render_template, request, send_file
import pandas as pd
import matplotlib 
matplotlib.use('Agg') # Configure Matplotlib for server-side image generation (no display needed)
import matplotlib.pyplot as plt
plt.style.use('static/vapt_style.mplstyle')
import matplotlib.colors as mcolors
import seaborn as sns
from io import BytesIO
import base64
from matplotlib.colors import LinearSegmentedColormap
import plotly.graph_objects as go
import time
import re
import plotly.express as px
from collections import defaultdict # Used for counting items in report generation
# For generating unique IDs for report downloads (more robust than timestamp for high traffic)
import uuid 
# For managing temporary data storage based on time (alternative to UUID)
import time 
# For styling Excel reports (fonts, sizes)
from openpyxl.styles import Font 
# For creating Microsoft Word documents
from docx import Document 
# For setting font size and color in Word documents
from docx.shared import Pt, RGBColor 
# For manipulating Word document XML elements (e.g., adding shading to tables)
from docx.oxml.ns import qn 
# For creating Word document XML elements dynamically
from docx.oxml import OxmlElement 
# For aligning tables in Word documents (e.g., center, left)
from docx.enum.table import WD_TABLE_ALIGNMENT 
# For aligning paragraphs in Word documents (e.g., center)
from docx.enum.text import WD_ALIGN_PARAGRAPH 

app = Flask(__name__)
# Set a secret key for Flask app security (important for session management, though not directly used in these routes)
app.config['SECRET_KEY'] = 'your_super_secret_key_here' 

# This dictionary temporarily stores processed dataframes for download.
# Each entry is identified by a unique 'download_id'.
# Key: download_id (string)
# Value: Another dictionary containing:
#        'vuln': Processed vulnerability DataFrame
#        'os_enum': Processed OS enumeration DataFrame
#        'port_enum': Processed Port enumeration DataFrame
# In a production application, consider a more robust caching solution (like Redis)
# or temporary file storage for larger datasets and to prevent memory issues.
# A mechanism to clean up old entries from 'memory_store' over time is recommended.
memory_store = {}

# Defines rules for classifying vulnerabilities into broader 'Attack Types' and 'Root Causes'.
# It uses keywords and regular expressions found in vulnerability names and descriptions.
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
            # Matches phrases like "version < X.Y", "installed version prior to Z", etc.
            "pattern": re.compile(r'\b(version|installed version|prior to|before)\s*(<|less than|v?[\d\.]+)', re.I),
            "classification": {'Attack_Type': 'Unpatched Vulnerabilities', 'Root_Cause': 'Old software version'}
        }
    ]
}

def get_vulnerability_classification(name, description):
    """
    Classifies a vulnerability based on keywords and regular expression patterns
    found within its name and description text.

    Args:
        name (str): The name of the vulnerability.
        description (str): The detailed description of the vulnerability.

    Returns:
        dict: A dictionary containing 'Attack_Type' and 'Root_Cause' for the vulnerability.
              Defaults to 'Information Disclosure' if no specific match is found.
    """
    # Combine name and description for comprehensive text analysis
    text = f"{str(name).lower()} {str(description).lower()}"

    # First, try to match using specific keywords
    for key, classification in VULNERABILITY_MAPPINGS["keywords"].items():
        if key in text:
            return classification

    # If no keyword match, try matching using regular expressions
    for rule in VULNERABILITY_MAPPINGS["regex"]:
        if rule["pattern"].search(text):
            return rule["classification"]

    # If no specific match is found, return the default classification
    return VULNERABILITY_MAPPINGS["keywords"]['default']

def generate_attack_root_matrix(df):
    """
    Generates a VAPT-style stacked bar chart showing 'Attack Type' vs 'Root Cause'
    using Plotly for enhanced visuals and interactivity.

    Returns:
        str or None: Base64-encoded PNG image of the stacked bar chart.
    """
    if df.empty or 'Attack_Type' not in df.columns or 'Root_Cause' not in df.columns:
        return None

    # Group and count occurrences
    grouped = df.groupby(['Attack_Type', 'Root_Cause']).size().reset_index(name='Count')

    # Sort attack types by total count (for x-axis order)
    total_counts = grouped.groupby('Attack_Type')['Count'].sum().sort_values(ascending=False)
    attack_order = total_counts.index.tolist()

    # Set categorical order (not reversed here)
    grouped['Attack_Type'] = pd.Categorical(
    grouped['Attack_Type'], categories=attack_order, ordered=True
    )

    # Reorder rows in grouped DataFrame to match attack_order (left to right)
    grouped = grouped.sort_values(by='Attack_Type')

    # Define a visually appealing color palette (optional)
    custom_colors = [
        "#4e79a7",  # Muted Blue
        "#76b7b2",  # Teal
        "#edc948",  # Mustard Yellow
        "#b07aa1",  # Purple
        "#ff9da7",  # Light Pink
        "#9c755f",  # Brown
        "#bab0ab",  # Gray
        "#17becf",  # Sky Blue
        "#8c564b"   # Dark Brown
        "#b07aa1",  # Soft Purple   
    ]

    # Create stacked bar chart using Plotly
    fig = px.bar(
        grouped,
        x='Attack_Type',
        y='Count',
        color='Root_Cause',
        color_discrete_sequence=custom_colors,
        title='Attack Type vs Root Cause',
        text_auto=True,
        labels={
            'Attack_Type': 'Attack Type',
            'Root_Cause': 'Root Cause',
            'Count': 'Number of Vulnerabilities'
        }
    )

    # Refine layout
    fig.update_layout(
        barmode='stack',
        title_font_size=18,
        xaxis_tickangle=-30,
        legend_title_text='Root Cause',
        template='plotly_white',
        margin=dict(l=40, r=40, t=60, b=40)
    )

    # Export to PNG image and return base64 string
    buf = BytesIO()
    fig.write_image(buf, format='png', width=1000, height=600, scale=3)  # Requires kaleido
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')



def generate_risk_breakdown_chart(df):
    """
    Generates a Plotly pie chart showing distribution of vulnerabilities across
    Critical, High, Medium, and Low risk levels with VAPT-style theming.

    Args:
        df (pd.DataFrame): DataFrame containing a 'Risk' column.

    Returns:
        str: Base64-encoded PNG image of the pie chart.
    """
    risks = ['Critical', 'High', 'Medium', 'Low']
    df = df[df['Risk'].isin(risks)]
    counts = df['Risk'].value_counts().reindex(risks, fill_value=0)

    risk_colors = {
        'Critical': '#b91c1c',  # Muted dark red
        'High': '#e11d48',      # Muted red
        'Medium': '#f59e0b',    # Muted orange
        'Low': '#60a5fa'        # Muted blue
    }

    labels = [f"{risk} ({counts[risk]})" for risk in risks]
    values = counts.tolist()
    colors = [risk_colors[risk] for risk in risks]
    pull = [0.08, 0.06, 0.03, 0.01]  # Slice separation to mimic "explode"

    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        pull=pull,
        marker=dict(colors=colors, line=dict(color='white', width=2)),
        textinfo='label+percent',
        textfont=dict(size=14, family="Arial", color="black"),
        insidetextorientation='radial',
        hole=0  # set to >0 for a donut chart
    )])

    fig.update_layout(
        title_text="Risk Level Distribution",
        title_font_size=20,
        margin=dict(t=60, b=20, l=20, r=20),
        height=500,
        showlegend=False
    )

    # Export to Base64 PNG
    buf = BytesIO()
    fig.write_image(buf, format="png", scale=3)  # scale controls DPI-like quality
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_vulnerability_heatmap(df):
    """
    Processes vulnerability data and generates a VAPT-style heatmap
    showing the count of vulnerabilities across risk levels per host,
    sorted by weighted severity score.

    Returns:
        tuple: (cleaned DataFrame, base64-encoded PNG image string)
    """

    valid_risks = ['Critical', 'High', 'Medium', 'Low']

    if 'Risk' not in df.columns or 'Host' not in df.columns:
        print("Error: 'Risk' or 'Host' column missing for heatmap generation.")
        return df, None

    # Clean and filter data
    df_clean = df[df['Risk'].isin(valid_risks)].dropna(subset=['Host']).copy()
    df_clean['Risk'] = pd.Categorical(df_clean['Risk'], categories=valid_risks, ordered=True)

    if df_clean.empty:
        return df_clean, None

    # Create pivot table: Host as rows, Risk as columns
    pivot = df_clean.groupby(['Host', 'Risk'], observed=True).size().unstack(fill_value=0)
    pivot = pivot.reindex(columns=valid_risks, fill_value=0)

    # Sort hosts by weighted severity
    severity_weights = pd.Series({'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1})
    weighted_scores = pivot.dot(severity_weights)
    pivot = pivot.loc[weighted_scores.sort_values(ascending=False).index]

    # Apply VAPT style
    plt.style.use('static/vapt_style.mplstyle')

    # Define red gradient colormap
    cmap = LinearSegmentedColormap.from_list(
        "custom_red",
        ['#ffffff', '#fee2e2', '#fecaca', '#ef4444', '#dc2626', '#991b1b'],
        N=100
    )

    fig, ax = plt.subplots(figsize=(10, 6))  # Match sizing from process_port_data

    sns.heatmap(
        pivot,
        annot=False,  # ❗️Turn off annotations for cleaner look
        fmt='d',
        cmap=cmap,
        linewidths=0.2,
        linecolor='#cccccc',
        cbar_kws={"label": "Number of Vulnerabilities"},
        ax=ax
    )

    ax.set_title("Risk Severity Heatmap", pad=20)
    ax.set_xlabel("Risk Level")
    ax.set_ylabel("Host")

    ax.tick_params(axis='x', rotation=0)
    ax.tick_params(axis='y')

    plt.tight_layout(pad=2.0)
    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=300, bbox_inches='tight')
    plt.close()
    buf.seek(0)

    img_uri = base64.b64encode(buf.read()).decode('utf-8')
    return df_clean, img_uri




def process_os_enumeration(df_original_raw):
    """
    Generates a VAPT-style horizontal bar chart showing number of hosts per full OS name
    using Plotly, styled consistently with the attack-root matrix chart.

    Args:
        df_original_raw (pd.DataFrame): Raw scan data including 'Name' and 'Plugin_Output'.

    Returns:
        tuple: (processed DataFrame, base64-encoded PNG image string)
    """
    if df_original_raw.empty or 'Plugin_Output' not in df_original_raw.columns or 'Name' not in df_original_raw.columns:
        return pd.DataFrame(), None

    # Filter for OS Identification rows
    df_os = df_original_raw[df_original_raw['Name'].str.strip() == 'OS Identification'].copy()

    # Extract full OS name
    def extract_os(text):
        lines = str(text).splitlines()
        for line in lines:
            if "Remote operating system :" in line:
                return line.split("Remote operating system :", 1)[1].strip()
            if "The remote host is running" in line:
                return line.split("The remote host is running", 1)[1].strip()
        return None

    df_os['Full_OS'] = df_os['Plugin_Output'].apply(extract_os)
    df_os = df_os.dropna(subset=['Full_OS'])

    if df_os.empty:
        return pd.DataFrame(), None

    # Count number of hosts per OS name
    os_counts = df_os.groupby('Full_OS')['Host'].nunique().reset_index(name='Host_Count')
    os_counts = os_counts.sort_values(by='Host_Count', ascending=True)

    # Define custom color palette (same as attack-root matrix)
    custom_colors = [
        "#4e79a7", "#76b7b2", "#edc948", "#b07aa1", "#ff9da7",
        "#9c755f", "#bab0ab", "#17becf", "#8c564b", "#b07aa1"
    ]

    # Create Plotly horizontal bar chart
    fig = px.bar(
        os_counts,
        x='Host_Count',
        y='Full_OS',
        orientation='h',
        color='Full_OS',
        color_discrete_sequence=custom_colors,
        text='Host_Count',
        title='Detected Operating Systems by Host Count',
        labels={'Full_OS': 'Detected OS', 'Host_Count': 'Number of Hosts'}
    )

    # Update layout to match attack-root chart styling
    fig.update_layout(
        barmode='stack',
        title_font_size=18,
        xaxis_title='Number of Hosts',
        yaxis_title='Detected OS (Full Version)',
        xaxis_tickangle=0,
        template='plotly_white',
        showlegend=False,
        margin=dict(l=250, r=40, t=60, b=40)
    )

    fig.update_traces(textposition='outside', cliponaxis=False)

    # Export to high-res PNG using kaleido
    buf = BytesIO()
    fig.write_image(buf, format='png', width=1000, height=600, scale=3)
    buf.seek(0)
    img_base64 = base64.b64encode(buf.read()).decode('utf-8')

    return df_os[['Host', 'Full_OS']], img_base64

def process_port_data(df_raw_ports_file):
    """
    Processes raw port enumeration data and generates a VAPT-style heatmap
    showing which ports are open on each host.

    Args:
        df_raw_ports_file (pd.DataFrame): Raw DataFrame containing 'Host' and 'Port' info.

    Returns:
        tuple: (processed DataFrame, base64-encoded PNG image string)
    """

    # Clean and validate data
    df_clean = df_raw_ports_file[df_raw_ports_file['Port'] != 0].dropna(subset=['Host']).copy()
    df_clean['Port'] = pd.to_numeric(df_clean['Port'], errors='coerce')
    df_clean = df_clean.dropna(subset=['Port'])
    df_clean['Port'] = df_clean['Port'].astype(int)

    if df_clean.empty:
        print("No valid port data found to generate heatmap.")
        return pd.DataFrame(), None

    # Create pivot table: Port as rows, Host as columns, 1 for open ports
    plot_df = df_clean[['Host', 'Port']].drop_duplicates()
    heatmap_df = plot_df.pivot_table(
        index='Port',
        columns='Host',
        aggfunc=lambda x: 1,
        fill_value=0
    )

    # Sort hosts by number of open ports (descending)
    sorted_hosts = heatmap_df.sum(axis=0).sort_values(ascending=False).index
    heatmap_df = heatmap_df[sorted_hosts]

    # Apply unified VAPT chart style (ensure file exists or adjust path)
    plt.style.use('static/vapt_style.mplstyle')

    # Define consistent color mapping: gray (0) to blue (1)
    cmap = LinearSegmentedColormap.from_list("custom_cmap", ['#f2f2f2', '#3b82f6'], N=256)
    
    # Dynamic sizing
    fig_width = min(12, max(6, len(heatmap_df.columns) * 0.4))
    fig_height = min(10, max(4, len(heatmap_df.index) * 0.25))
    fig, ax = plt.subplots(figsize=(fig_width,fig_height))
    #if len(heatmap_df.columns) > 50 or len(heatmap_df.index) > 50:
     #   fig_width = 6
      #  fig_height = 15

    sns.heatmap(
        heatmap_df,
        annot=False,
        fmt='d',
        cmap=cmap,
        cbar=False,
        linewidths=0.2,
        linecolor='black',
        ax=ax,
        square=False,     # Avoid force-squaring (helps with spacing)
        clip_on=False 
    )
    #ax.set_xlim(-0.1, len(heatmap_df.columns) -0.5)
    # Unified label formatting
    ax.set_aspect('auto')  # prevents stretching
    ax.set_title("Port Enumeration Heatmap", weight='bold', pad=10)
    ax.set_xlabel("Host IP", weight='bold', fontsize=8)
    ax.set_ylabel("Port Number", weight='bold', fontsize=8)
    ax.set_xticklabels(ax.get_xticklabels(), rotation=45, fontsize=6)
    ax.set_yticklabels(ax.get_yticklabels(), rotation=0,  fontsize=6)
    #ax.tick_params(axis='y', pad=0)

    plt.tight_layout(pad=0.5)
    #plt.subplots_adjust(left=0.15)

    buf = BytesIO()
    #plt.tight_layout(pad=0.5)
    plt.savefig(buf, format='png', dpi=300, bbox_inches='tight')
    plt.close()
    buf.seek(0)

    img_uri = base64.b64encode(buf.read()).decode('utf-8')
    return df_clean, img_uri

def generate_summary_table(df, all_hosts):
    """
    Generates a vulnerability summary table including all provided hosts,
    even if they have zero vulnerabilities. All 'Final' columns are set to 0.
    
    Args:
        df (pd.DataFrame): Cleaned vulnerability data with 'Host' and 'Risk'.
        all_hosts (list): List of all scanned IPs (including clean ones).
    
    Returns:
        pd.DataFrame: Summary table.
    """
    risks = ['Critical', 'High', 'Medium', 'Low']
    summary_rows = []

    for host in all_hosts:
        row = {'Host': host}
        host_data = df[df['Host'] == host]

        for risk in risks:
            count = host_data[host_data['Risk'] == risk].shape[0]
            row[f'{risk}_Initial'] = count
            row[f'{risk}_Final'] = 0  # Always zero

        summary_rows.append(row)

    summary_df = pd.DataFrame(summary_rows)

    # Add Grand Total row
    total_row = {'Host': 'Grand Total'}
    for risk in risks:
        total_row[f'{risk}_Initial'] = summary_df[f'{risk}_Initial'].sum()
        total_row[f'{risk}_Final'] = 0

    summary_df = pd.concat([summary_df, pd.DataFrame([total_row])], ignore_index=True)
    return summary_df


def process_risk_data(df_raw, vapt_type):
    """
    Orchestrates the processing of vulnerability data for risk analysis.
    This includes filtering, deduplication, vulnerability classification (assigning Attack Type/Root Cause),
    final cleaning, and generating all risk-related dashboard graphs.

    Args:
        df_raw (pd.DataFrame): The initial raw DataFrame containing vulnerability scan results.
        vapt_type (str): The type of VAPT (e.g., "internal", "external") which may
                         trigger specific filtering rules.

    Returns:
        tuple: A tuple containing:
            - df_cleaned (pd.DataFrame): The final, cleaned, and sorted DataFrame of vulnerabilities
                                         ready for display in tables.
            - risk_breakdown_uri (str): Base64 URI for the Risk Breakdown chart.
            - attack_type_uri (str): Base64 URI for the Attack Type Distribution chart.
            - attack_root_uri (str): Base64 URI for the Attack Type vs Root Cause chart.
            - heatmap_uri (str): Base64 URI for the Risk Severity Heatmap.
    """
    # Create a copy of the raw DataFrame to perform modifications without affecting the original
    df_vulnerabilities = df_raw.copy() 

    # 1. Apply VAPT Type Specific Filtering
    # If the VAPT type is 'internal', certain SSL certificate issues are filtered out.
    if vapt_type == "internal" and "Name" in df_vulnerabilities.columns:
        df_vulnerabilities = df_vulnerabilities[~df_vulnerabilities["Name"].isin([
            "SSL Certificate Cannot Be Trusted",
            "SSL Self-Signed Certificate",
            "SSL Certificate with Wrong Hostname"
        ])]

    # 2. Remove Duplicate Vulnerability Entries
    # Deduplicate based on a combination of risk, host, name, synopsis, and description
    df_vulnerabilities = df_vulnerabilities.drop_duplicates(subset=['Risk', 'Host', 'Name', 'Synopsis', 'Description'])

    # 3. Classify Vulnerabilities
    # Apply the classification logic to add 'Attack_Type' and 'Root_Cause' columns
    df_vulnerabilities[['Attack_Type', 'Root_Cause']] = df_vulnerabilities.apply(
        lambda row: pd.Series(get_vulnerability_classification(row['Name'], row['Description'])), axis=1
    )

    # 4. Final Cleaning for Dashboard Charts and Tables
    # Filter to include only standard risk levels ('Critical', 'High', 'Medium', 'Low')
    # And remove any entries where the 'Host' information is missing.
    df_cleaned = df_vulnerabilities[df_vulnerabilities['Risk'].isin(['Critical', 'High', 'Medium', 'Low'])].dropna(subset=['Host'])

    # --- Sorting Logic for Display and Reports ---
    risk_order = ['Critical', 'High', 'Medium', 'Low']
    # Convert the 'Risk' column to a categorical type with a defined order.
    # This ensures that sorting by 'Risk' follows the specified hierarchy.
    df_cleaned['Risk'] = pd.Categorical(df_cleaned['Risk'], categories=risk_order, ordered=True)
    
    # Sort the DataFrame first by 'Risk' (using the categorical order)
    # and then by 'Name' alphabetically for consistent grouping of similar vulnerabilities.
    if 'Name' in df_cleaned.columns:
        df_cleaned = df_cleaned.sort_values(by=['Risk', 'Name'])
    else:
        # Fallback: if 'Name' column is unexpectedly missing, just sort by 'Risk'
        df_cleaned = df_cleaned.sort_values(by='Risk')
        print("Warning: 'Name' column not found for secondary sorting in detailed findings.")

    # --- Reorder Columns for Display ---
    # Get the current list of columns
    cols = df_cleaned.columns.tolist()
    # Move the 'Risk' column to the very first position if it exists
    if 'Risk' in cols:
        cols.remove('Risk')
        cols.insert(0, 'Risk')
    df_cleaned = df_cleaned[cols] # Apply the new column order

    # 5. Generate Dashboard Graphs (using the cleaned DataFrame)
    heatmap_df_for_return, heatmap_uri = generate_vulnerability_heatmap(df_cleaned)
    risk_breakdown_uri = generate_risk_breakdown_chart(df_cleaned)
    attack_root_uri = generate_attack_root_matrix(df_cleaned)

    # Return the fully processed DataFrame and all generated graph URIs
    return df_cleaned, risk_breakdown_uri, attack_root_uri, heatmap_uri

@app.route('/')
def index():
    """
    Renders the initial file upload form page.
    This is the landing page for the application.
    """
    return render_template('upload.html')

@app.route('/generate-dashboard', methods=['POST'])
def generate_dashboard():
    """
    Handles the file upload from the user, orchestrates all data processing
    (for vulnerabilities, OS, and ports), and then renders the main VAPT dashboard.
    """
    # Retrieve uploaded files and form data from the user request
    vuln_file = request.files.get('vuln_file') # Vulnerability CSV file
    port_file = request.files.get('port_file') # Port enumeration CSV file
    company = request.form.get('company', '').strip() # Company name entered by user
    vapt_type = request.form.get('vapt_type', '').strip().lower() # Type of VAPT (internal/external)

    


    # Basic input validation: ensure all required fields/files are provided
    if not vuln_file or not company or not port_file:
        return "Missing input: Please provide both the vulnerability file, port file, and company name.", 400
    
    # Generate a unique identifier for this specific dashboard generation session.
    # This ID will be used to retrieve the correct dataframes for report downloads.
    # Using a timestamp is simple; `uuid.uuid4()` is more robust for high concurrency.
    download_id = str(int(time.time())) # Simple timestamp ID for demonstration

    # --- Data Loading and Initial Cleaning ---
    # 1. Process the Vulnerability CSV file
    df_raw_vuln = pd.read_csv(vuln_file)
    # Clean column names by stripping whitespace and replacing spaces with underscores
    df_raw_vuln.columns = df_raw_vuln.columns.str.strip().str.replace(" ", "_")
    # Rename 'Risk_Factor' column to 'Risk' for consistency
    df_raw_vuln = df_raw_vuln.rename(columns={"Risk_Factor": "Risk"})
    
    # 2. Process the Port Enumeration CSV file
    df_raw_port = pd.read_csv(port_file)
    # Clean column names by stripping whitespace and replacing spaces with underscores
    df_raw_port.columns = df_raw_port.columns.str.strip().str.replace(" ", "_")
    # If your port file has different column names for 'Port' or 'Host',
    # you would add specific renames here. E.g.:
    # df_raw_port = df_raw_port.rename(columns={"Service_Port": "Port_Number"})

    # Get all unique hosts from vulnerability and port files
    all_hosts = sorted(set(df_raw_vuln['Host'].dropna().unique()).union(
                   set(df_raw_port['Host'].dropna().unique())))

    # --- Data Processing for Dashboard Components ---
    # 2. Process Vulnerability Risk Data:
    # This function handles all filtering, classification, and generates the risk-related charts.
    df_cleaned_for_display, risk_breakdown_uri, attack_root_uri, heatmap_uri = \
        process_risk_data(df_raw_vuln, vapt_type)

    # 3. Process OS Enumeration Data:
    # This function extracts OS information and generates the OS distribution chart.
    # It uses the raw vulnerability DataFrame as OS info is often part of it.
    df_os_enumerated, os_enumeration_uri = process_os_enumeration(df_raw_vuln)

    # 4. Process Port Enumeration Data:
    # This function extracts port information and generates the port heatmap.
    # It uses the dedicated raw port DataFrame.
    df_ports_processed, port_enumeration_uri = process_port_data(df_raw_port)

    summary_df = generate_summary_table(df_cleaned_for_display, all_hosts)
    summary_table = summary_df.to_dict(orient='records')
    memory_store[download_id] = {  # ensure the base key exists
    'summary_table': summary_table
}

    # --- Store Processed Data for Downloads ---
    # Store the results in the global in-memory store using the unique download_id.
    # This allows download routes to retrieve the specific data for this dashboard session.
    memory_store[download_id] = {
        'vuln': df_cleaned_for_display, # Data for detailed vulnerability table and reports
        'os_enum': df_os_enumerated,     # Data for OS enumeration report
        'port_enum': df_ports_processed,  # Data for Port enumeration report
        'summary_table': summary_table
    }
    
    # --- Prepare Summary Counts for Dashboard Display ---
    # Get the counts of Critical, High, Medium, and Low risks from the cleaned vulnerability data.
    critical_count = int(df_cleaned_for_display['Risk'].value_counts().get('Critical', 0))
    high_count = int(df_cleaned_for_display['Risk'].value_counts().get('High', 0))
    medium_count = int(df_cleaned_for_display['Risk'].value_counts().get('Medium', 0))
    low_count = int(df_cleaned_for_display['Risk'].value_counts().get('Low', 0))

    # --- Render Dashboard ---
    # Pass all generated chart URIs, table data, company info, and the download ID to the template.
    return render_template('dashboard.html',
        heatmap_uri=heatmap_uri,
        risk_breakdown_uri=risk_breakdown_uri,
        attack_root_uri=attack_root_uri,
        os_enumeration_uri=os_enumeration_uri,
        port_enumeration_uri=port_enumeration_uri,
        column_names=df_cleaned_for_display.columns.tolist(), # Column headers for the detailed findings table
        row_data=df_cleaned_for_display.values.tolist(),     # Row data for the detailed findings table
        company=company,                                     # Company name for dashboard title
        critical_count=critical_count,                       # Count of critical vulnerabilities
        high_count=high_count,                               # Count of high vulnerabilities
        medium_count=medium_count,                           # Count of medium vulnerabilities
        low_count=low_count,                                 # Count of low vulnerabilities
        download_id=download_id,                            # Unique ID for linking downloads
        summary_table=summary_table            # Summary table data for download
    )

@app.route('/download-excel/<report_type>/<company>/<download_id>')
def download_excel(report_type, company, download_id):
    """
    Handles requests to download data as an Excel (.xlsx) file.

    Args:
        report_type (str): Specifies which type of report data to download ('vuln', 'os_enum', 'port_enum').
        company (str): The company name, used for the downloaded file's name.
        download_id (str): The unique ID corresponding to the stored session data.

    Returns:
        Flask.Response: An Excel file for download, or a 'Data not found' error.
    """
    # Check if the download_id exists in memory_store and if the requested report_type data is present
    if download_id not in memory_store or report_type not in memory_store[download_id]:
        print(f"DEBUG: Data not found for download_id: {download_id}, report_type: {report_type}")
        return "Data not found or expired. Please regenerate the dashboard.", 404

    df = memory_store[download_id][report_type] # Retrieve the specific DataFrame
    excel_stream = BytesIO() # Create an in-memory binary stream for the Excel file

    # Use Pandas' ExcelWriter with openpyxl engine for advanced styling
    with pd.ExcelWriter(excel_stream, engine='openpyxl') as writer:
        df.to_excel(writer, index=False, sheet_name='Report') # Write DataFrame to an Excel sheet
        workbook = writer.book # Access the underlying Openpyxl workbook
        worksheet = writer.sheets['Report'] # Access the specific sheet

        # Define font styles for headers and data cells
        header_font = Font(name='Cambria', size=12, bold=True)
        data_font = Font(name='Cambria', size=11) 

        # Apply header font to the first row (Excel row 1)
        for cell in worksheet[1]:
            cell.font = header_font
        # Apply data font to all subsequent rows (starting from Excel row 2)
        for row in worksheet.iter_rows(min_row=2):
            for cell in row:
                cell.font = data_font
        
        # Auto-fit columns to content width for better readability in Excel
        for column in worksheet.columns:
            max_length = 0
            column_name = column[0].column_letter # Get the letter of the current column (e.g., 'A', 'B')
            for cell in column:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(str(cell.value))
                except:
                    pass
            adjusted_width = (max_length + 2) * 1.2 # Calculate adjusted width with some padding
            worksheet.column_dimensions[column_name].width = adjusted_width # Apply width


    excel_stream.seek(0) # Reset stream position to the beginning before sending
    return send_file(
        excel_stream, # The generated Excel file stream
        as_attachment=True, # Forces browser to download as an attachment
        download_name=f"{company}_{report_type}_report.xlsx", # Suggested filename for download
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' # MIME type for Excel files
    )

@app.route('/download-word/<report_type>/<company>/<download_id>')
def download_word(report_type, company, download_id):
    """
    Handles requests to download data as a Word (.docx) file.

    Args:
        report_type (str): Specifies which type of report data to download ('vuln', 'os_enum', 'port_enum').
        company (str): The company name, used for the downloaded file's name and within the report.
        download_id (str): The unique ID corresponding to the stored session data.

    Returns:
        Flask.Response: A Word file for download, or a 'Data not found' error.
    """
    # Check if the download_id exists in memory_store and if the requested report_type data is present
    if download_id not in memory_store or report_type not in memory_store[download_id]:
        print(f"DEBUG: Data not found for download_id: {download_id}, report_type: {report_type}")
        return "Data not found or expired. Please regenerate the dashboard.", 404

    df = memory_store[download_id][report_type] # Retrieve the specific DataFrame
    doc = Document() # Create a new Word document
    style = doc.styles['Normal'] # Get the default 'Normal' style
    style.font.name = 'Cambria' # Set default font name
    style.font.size = Pt(12) # Set default font size

    # Add a main heading to the Word document, including company name and generation date
    doc.add_heading(f'{company} - VAPT Report', level=0)
    doc.add_paragraph(f'Generated on: {time.strftime("%Y-%m-%d %H:%M:%S")}')
    doc.add_page_break() # Add a page break after the title section


    if report_type == 'vuln': # Logic for generating the detailed vulnerability report
        doc.add_heading('Detailed Vulnerability Findings', level=1)
        
        # Rename columns for display in Word if their programmatic names (with underscores)
        # are different from desired human-readable names (with spaces).
        # 'errors='ignore'' prevents errors if a column doesn't exist.
        df_for_word = df.rename(columns={'Plugin_Output': 'Plugin Output', 'See_Also': 'See Also'}, errors='ignore')
        
        # Define prefixes for vulnerability IDs (e.g., C1 for Critical, H2 for High)
        risk_prefix = {'Critical': 'C', 'High': 'H', 'Medium': 'M', 'Low': 'L'} 
        # Define RGB colors for vulnerability titles based on their risk level
        risk_colors = {
            'Critical': RGBColor(192, 0, 0),    # Dark Red
            'High': RGBColor(255, 0, 0),        # Bright Red
            'Medium': RGBColor(237, 125, 49),   # Orange
            'Low': RGBColor(47, 84, 150)        # Dark Blue
        }
        risk_order = ['Critical', 'High', 'Medium', 'Low'] # Define the order to process risk levels
        risk_counters = defaultdict(int) # A dictionary to keep track of counts for each risk prefix

        # Helper function to add a bold label (e.g., "Synopsis:") to the document
        def add_bold_label(label):
            p = doc.add_paragraph()
            run = p.add_run(label)
            run.bold = True

        # Helper function to add a shaded box containing plugin output for a host
        def add_plugin_output_box(doc, host, output_text):
            table = doc.add_table(rows=1, cols=1) # Create a single-cell table
            cell = table.cell(0, 0)
            cell.text = f"Host: {host}\n\nOutput:\n{output_text}" # Content of the box
            # Apply shading (light grey) to the cell
            shading_elm = OxmlElement('w:shd')
            shading_elm.set(qn('w:fill'), "EDEDED") 
            cell._tc.get_or_add_tcPr().append(shading_elm)
            # Apply a monospace font and smaller size for the content within the box
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.font.name = 'Courier New' 
                    run.font.size = Pt(10)

        # Iterate through each risk level in the defined order
        for risk_level in risk_order:
            prefix = risk_prefix.get(risk_level, 'U') # Get the prefix (e.g., 'C', 'H'), default to 'U' if not found
            # Filter the DataFrame to get vulnerabilities specific to the current risk level
            risk_df = df_for_word[df_for_word['Risk'] == risk_level]
            if risk_df.empty:
                continue # Skip to the next risk level if no vulnerabilities are found

            # Group vulnerabilities by their 'Name' to consolidate multiple occurrences of the same vulnerability
            grouped = risk_df.groupby('Name')
            for name, group in grouped:
                risk_counters[prefix] += 1 # Increment the counter for this risk prefix
                # Create the vulnerability title (e.g., "C1: SQL Injection") with bold text and appropriate color
                title = f"{prefix}{risk_counters[prefix]}: {name}"
                p = doc.add_paragraph()
                run = p.add_run(title)
                run.bold = True
                run.font.color.rgb = risk_colors.get(risk_level, RGBColor(0,0,0)) # Apply color, default to black
                
                doc.add_paragraph('') # Add an empty line for visual spacing

                first = group.iloc[0] # Take the first row of the grouped vulnerabilities for common details
                
                # Add Synopsis section if available
                if pd.notna(first.get('Synopsis')):
                    add_bold_label("Synopsis:")
                    doc.add_paragraph(str(first['Synopsis']))
                
                # Add Description section if available
                if pd.notna(first.get('Description')):
                    add_bold_label("Description:")
                    doc.add_paragraph(str(first['Description']))
                
                # Add Affected IP Addresses section if available
                if 'Host' in group.columns:
                    add_bold_label("Affected IP Addresses:")
                    # Get unique, non-empty host IPs and format them
                    hosts = group['Host'].dropna().astype(str).unique()
                    if hosts.size > 0:
                        doc.add_paragraph(', '.join(hosts))
                    else:
                        doc.add_paragraph('No specific hosts identified.')

                # Add Plugin Output section for each instance of the vulnerability (per host)
                if 'Plugin Output' in group.columns:
                    add_bold_label("Plugin Output:")
                    for _, row in group.iterrows():
                        host = row.get('Host', 'Unknown Host') # Get host, default if missing
                        output = row.get('Plugin Output', '') # Get plugin output, default if missing
                        if pd.notna(output) and str(output).strip(): # Check if output is not empty/whitespace
                            add_plugin_output_box(doc, str(host), str(output)) # Add output in a shaded box
                        else:
                            doc.add_paragraph(f"No specific plugin output for Host: {host}")

                # Add Remediation (Solution) section if available
                if pd.notna(first.get('Solution')):
                    add_bold_label("Remediation:")
                    doc.add_paragraph(str(first['Solution']))
                
                # Add Reference (See Also) section if available
                if pd.notna(first.get('See Also')):
                    add_bold_label("Reference:")
                    doc.add_paragraph(str(first['See Also']))
                
                doc.add_paragraph('---') # Add a separator line after each vulnerability entry
                doc.add_paragraph('') # Add an extra empty line for better visual separation


    elif report_type == 'os_enum': # Logic for generating the Operating System Enumeration report
        doc.add_heading('Operating System Enumeration', level=1)
        if df.empty:
            doc.add_paragraph("No Operating System enumeration data available.")
        else:
            display_columns = ['Host', 'OS Name'] # Define columns to include in this report's table
            # Check if all required columns are present in the DataFrame
            if not all(col in df.columns for col in display_columns):
                doc.add_paragraph("Required columns for OS enumeration report (Host, OS Name) are missing.")
            else:
                table = doc.add_table(rows=1, cols=len(display_columns)) # Create a new table
                table.alignment = WD_TABLE_ALIGNMENT.CENTER # Center align the table
                table.style = 'Table Grid' # Apply a default grid style

                # Add header row to the table
                hdr_cells = table.rows[0].cells
                for i, col in enumerate(display_columns):
                    cell = hdr_cells[i]
                    cell.text = col # Set header text
                    for paragraph in cell.paragraphs:
                        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER # Center align header text
                        for run in paragraph.runs:
                            run.font.name = 'Cambria' # Set font
                            run.font.size = Pt(12) # Set font size
                            run.bold = True # Make header text bold
                    # Add light grey shading to header cells
                    shading_elm = OxmlElement('w:shd')
                    shading_elm.set(qn('w:fill'), "EDEDED")
                    cell._tc.get_or_add_tcPr().append(shading_elm)

                # Add data rows to the table
                for _, row in df[display_columns].iterrows(): # Iterate through DataFrame rows
                    cells = table.add_row().cells # Add a new row
                    for i, col in enumerate(display_columns):
                        cells[i].text = str(row[col]) # Populate cell with data
                        for paragraph in cells[i].paragraphs:
                            paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER # Center align cell text
                            for run in paragraph.runs:
                                run.font.name = 'Cambria' # Set font
                                run.font.size = Pt(12) # Set font size
                doc.add_paragraph('') # Add spacing after the table


    elif report_type == 'port_enum': # Logic for generating the Port Enumeration report
        doc.add_heading('Port Enumeration Details', level=1)
        if df.empty:
            doc.add_paragraph("No Port enumeration data available.")
        else:
            # Define columns to include in this report's table (Host and Port)
            display_columns = ['Host', 'Port'] 
            # Check if all required columns are present in the DataFrame
            if not all(col in df.columns for col in display_columns):
                doc.add_paragraph("Required columns for Port enumeration report (Host, Port) are missing.")
            else:
                table = doc.add_table(rows=1, cols=len(display_columns)) # Create a new table
                table.alignment = WD_TABLE_ALIGNMENT.CENTER # Center align the table
                table.style = 'Table Grid' # Apply a default grid style

                # Add header row to the table
                hdr_cells = table.rows[0].cells
                for i, col in enumerate(display_columns):
                    cell = hdr_cells[i]
                    cell.text = col # Set header text
                    for paragraph in cell.paragraphs:
                        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER # Center align header text
                        for run in paragraph.runs:
                            run.font.name = 'Cambria' # Set font
                            run.font.size = Pt(12) # Set font size
                            run.bold = True # Make header text bold
                    # Add light grey shading to header cells
                    shading_elm = OxmlElement('w:shd')
                    shading_elm.set(qn('w:fill'), "EDEDED")
                    cell._tc.get_or_add_tcPr().append(shading_elm)

                # Add data rows to the table
                for _, row in df[display_columns].iterrows(): # Iterate through DataFrame rows
                    cells = table.add_row().cells # Add a new row
                    for i, col in enumerate(display_columns):
                        cells[i].text = str(row[col]) # Populate cell with data
                        for paragraph in cells[i].paragraphs:
                            paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER # Center align cell text
                            for run in paragraph.runs:
                                run.font.name = 'Cambria' # Set font
                                run.font.size = Pt(12) # Set font size
                doc.add_paragraph('') # Add spacing after the table

    else: # Fallback logic for any other (unknown) report types
        doc.add_heading(f'{report_type.capitalize()} Report', level=1)
        if df.empty:
            doc.add_paragraph(f"No data available for {report_type.capitalize()} report.")
        else:
            # For unknown report types, generate a generic table with all DataFrame columns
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

    word_stream = BytesIO() # Create an in-memory binary stream for the Word file
    doc.save(word_stream) # Save the generated Word document to the stream
    word_stream.seek(0) # Reset stream position to the beginning

    return send_file(
        word_stream, # The generated Word document stream
        as_attachment=True, # Forces browser to download as an attachment
        download_name=f"{company}_{report_type}_report.docx", # Suggested filename for download
        mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document' # MIME type for Word files
    )

@app.route('/download-summary-word/<company>/<download_id>')
def download_summary_word(company, download_id):
    summary_data = request.args.get("summary_table")
    if not summary_data:
        summary_data = memory_store.get(download_id, {}).get("summary_table")

    if not summary_data:
        return "Summary data not found. Please regenerate the dashboard.", 404

    summary_df = pd.DataFrame(summary_data)
    doc = Document()
    doc.add_heading(f'{company} - Risk Summary by Host', level=1)

    if summary_df.empty:
        doc.add_paragraph("No summary data available.")
    else:
        table = doc.add_table(rows=2, cols=9)
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        table.style = 'Table Grid'

        first_row = table.rows[0].cells
        second_row = table.rows[1].cells

        # Merge and set "Host" header
        first_row[0].text = "Host"
        first_row[0].merge(second_row[0])

        # Risk categories and colors
        risk_categories = ['Critical', 'High', 'Medium', 'Low']
        risk_colors = {
            'Critical': RGBColor(192, 0, 0),    # Dark Red
            'High': RGBColor(255, 0, 0),        # Bright Red
            'Medium': RGBColor(237, 125, 49),   # Orange
            'Low': RGBColor(47, 84, 150)        # Dark Blue
        }

        col_idx = 1
        for risk in risk_categories:
            # Merge header cells for each risk category
            merged_cell = first_row[col_idx]
            merged_cell.text = risk
            merged_cell.merge(first_row[col_idx + 1])

            # Style merged top cell
            for para in merged_cell.paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in para.runs:
                    run.font.name = 'Cambria'
                    run.font.size = Pt(12)
                    run.bold = True
                    run.font.color.rgb = risk_colors[risk]
            shading = OxmlElement('w:shd')
            shading.set(qn('w:fill'), "EDEDED")
            merged_cell._tc.get_or_add_tcPr().append(shading)

            # Add subheaders
            second_row[col_idx].text = "Initial"
            second_row[col_idx + 1].text = "Final"
            col_idx += 2

        # Style all subheaders
        for cell in second_row[1:]:
            for para in cell.paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in para.runs:
                    run.font.name = 'Cambria'
                    run.font.size = Pt(11)
                    run.bold = True
            shading = OxmlElement('w:shd')
            shading.set(qn('w:fill'), "EDEDED")
            cell._tc.get_or_add_tcPr().append(shading)

        # Add data rows
        for _, row in summary_df.iterrows():
            cells = table.add_row().cells
            for i, col in enumerate(summary_df.columns):
                cells[i].text = str(row[col])
                for para in cells[i].paragraphs:
                    para.alignment = WD_ALIGN_PARAGRAPH.CENTER if i > 0 else WD_ALIGN_PARAGRAPH.LEFT
                    for run in para.runs:
                        run.font.name = 'Cambria'
                        run.font.size = Pt(11)

    doc.add_paragraph("")  # spacing
    stream = BytesIO()
    doc.save(stream)
    stream.seek(0)

    return send_file(
        stream,
        as_attachment=True,
        download_name=f"{company}_risk_summary.docx",
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )

if __name__ == '__main__':
    # Run the Flask application in debug mode.
    # In debug mode, the server will automatically reload on code changes
    # and provide a debugger in the browser if errors occur.
    # Set debug=False for production environments.
    app.run(debug=True)