from flask import Flask, render_template, request, send_file
import pandas as pd
import matplotlib
matplotlib.use('Agg') # Configure Matplotlib for server-side image generation (no display needed)
import matplotlib.pyplot as plt
import matplotlib.colors as mcolors
import seaborn as sns
from io import BytesIO
import base64
from matplotlib.colors import LinearSegmentedColormap
import time
import re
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

def generate_attack_type_graph(df):
    """
    Generates a bar chart showing the distribution of identified 'Attack Types'.

    Args:
        df (pd.DataFrame): The DataFrame containing processed vulnerability data,
                           including the 'Attack_Type' column.

    Returns:
        str: A Base64 encoded string of the PNG image of the bar chart.
    """
    # Count the occurrences of each unique Attack_Type
    counts = df['Attack_Type'].value_counts()
    plt.figure(figsize=(8, 6)) # Set chart size
    bars = plt.bar(counts.index, counts.values, color='#3b82f6') # Create blue bars
    plt.title("Attack Type Distribution") # Set chart title
    plt.xticks(rotation=45, ha='right') # Rotate x-axis labels for readability
    
    # Add count values on top of each bar
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2, height, f'{int(height)}', ha='center', va='bottom')
    
    plt.tight_layout() # Adjust layout to prevent labels from overlapping
    buf = BytesIO() # Create an in-memory buffer to save the image
    plt.savefig(buf, format='png', dpi=300) # Save the chart to the buffer as PNG
    plt.close() # Close the plot to free up memory
    buf.seek(0) # Reset buffer's position to the beginning
    # Encode the image to Base64 for embedding in HTML
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_attack_root_matrix(df):
    """
    Generates a stacked bar chart showing the relationship between 'Attack Type'
    and their underlying 'Root Cause'.

    Args:
        df (pd.DataFrame): The DataFrame containing processed vulnerability data,
                           including 'Attack_Type' and 'Root_Cause' columns.

    Returns:
        str or None: A Base64 encoded string of the PNG image of the stacked bar chart,
                     or None if the DataFrame is empty or missing required columns.
    """
    # Check if the DataFrame is empty or essential columns are missing
    if df.empty or 'Attack_Type' not in df.columns or 'Root_Cause' not in df.columns:
        return None

    # Create a pivot table to count vulnerabilities for each Attack Type and Root Cause combination
    pivot = df.groupby(['Attack_Type', 'Root_Cause']).size().unstack(fill_value=0)

    fig, ax = plt.subplots(figsize=(12, 6)) # Set chart size
    pivot.plot(
        kind='bar',    # Create a bar chart
        stacked=True,  # Stack the bars to show Root Causes within each Attack Type
        colormap='Set3', # Use a 'Set3' colormap for distinct colors
        edgecolor='black', # Add black edges to bars
        alpha=0.9,     # Set transparency
        ax=ax          # Plot on the defined axes
    )

    plt.title('Attack Type vs Root Cause', fontsize=14, weight='bold', pad=15) # Set title
    plt.xlabel('Attack Type', fontsize=12) # Set x-axis label
    plt.ylabel('No. of Vulnerabilities', fontsize=12) # Set y-axis label
    plt.xticks(rotation=30, ha='right', fontsize=10) # Rotate x-axis labels
    plt.yticks(fontsize=10) # Set y-axis tick font size
    # Place legend outside the plot area for better readability
    plt.legend(title='Root_Cause', bbox_to_anchor=(1.02, 1), loc='upper left', fontsize=9, title_fontsize=10)
    plt.tight_layout() # Adjust layout

    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=300)
    plt.close()
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_risk_breakdown_chart(df):
    """
    Generates a pie chart showing the distribution of vulnerabilities across
    'Critical', 'High', 'Medium', and 'Low' risk levels.

    Args:
        df (pd.DataFrame): The DataFrame containing processed vulnerability data,
                           including the 'Risk' column.

    Returns:
        str: A Base64 encoded string of the PNG image of the pie chart.
    """
    risks = ['Critical', 'High', 'Medium', 'Low'] # Define the order of risk levels
    df = df[df['Risk'].isin(risks)] # Filter to include only valid risk levels
    counts = df['Risk'].value_counts().reindex(risks, fill_value=0) # Count occurrences and reindex to maintain order

    # Define sleek, modern colors for each risk level
    colors = {
        'Critical': '#ef4444',  # Red
        'High': '#f97316',      # Orange
        'Medium': '#3b82f6',    # Blue
        'Low': '#10b981'        # Green
    }

    fig, ax = plt.subplots(figsize=(6.5, 6.5)) # Set chart size
    # Explode slices to emphasize critical/high risks in the pie chart
    explode = [0.08, 0.06, 0.03, 0.01] 

    wedges, texts, autotexts = ax.pie(
        counts, # Data for the pie chart
        labels=[f"{risk} ({count})" for risk, count in counts.items()], # Labels for each slice (e.g., "Critical (10)")
        autopct='%1.1f%%', # Format percentage display (e.g., "25.5%")
        startangle=140, # Starting angle for the first slice
        explode=explode, # Apply the explode effect
        shadow=False,  # No shadow for a cleaner look
        colors=[colors[risk] for risk in counts.index], # Apply defined colors
        wedgeprops={'edgecolor': 'white', 'linewidth': 2}, # White border for slices
        textprops={'fontsize': 10} # Font size for inner text labels
    )

    # Set properties for the percentage text (auto-text) and outer labels
    plt.setp(autotexts, size=11, weight='bold', color='black')
    plt.setp(texts, size=11)

    ax.set_title("Risk Breakdown", fontsize=16, weight='bold', pad=20) # Set chart title
    plt.tight_layout() # Adjust layout

    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=300)
    plt.close()
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_vulnerability_heatmap(df):
    """
    Generates a heatmap visualizing the number of vulnerabilities for each host
    across different risk levels. Hosts are sorted by their total weighted risk.

    Args:
        df (pd.DataFrame): The DataFrame containing processed vulnerability data,
                           including 'Risk' and 'Host' columns.

    Returns:
        tuple: A tuple containing:
            - df_clean (pd.DataFrame): The cleaned DataFrame used for the heatmap.
            - img_uri (str or None): A Base64 encoded string of the PNG image of the heatmap,
                                     or None if the DataFrame is empty or missing required columns.
    """
    valid_risks = ['Critical', 'High', 'Medium', 'Low']

    # Check if essential columns are present before proceeding
    if "Risk" not in df.columns or "Host" not in df.columns:
        print("Error: 'Risk' or 'Host' column missing for heatmap generation.")
        return df, None # Return original df and None if columns are missing

    # Filter for valid risk levels and drop rows with missing host information
    df_clean = df[df["Risk"].isin(valid_risks)].dropna(subset=["Host"]).copy()
    # Convert 'Risk' to a categorical type with a defined order for proper sorting
    df_clean["Risk"] = pd.Categorical(df_clean["Risk"], categories=valid_risks, ordered=True)
    if df_clean.empty:
        return df_clean, None # Return empty df and None if no relevant data after filtering

    # Create a pivot table: Hosts as index, Risk levels as columns, values are counts
    pivot = df_clean.groupby(["Host", "Risk"], observed=True).size().unstack(fill_value=0)
    pivot = pivot.reindex(columns=valid_risks, fill_value=0) # Ensure all risk columns are present
    
    # Calculate a weighted score for each host to sort them by overall severity
    severity_weights = pd.Series({"Critical": 4, "High": 3, "Medium": 2, "Low": 1})
    weighted_scores = pivot.dot(severity_weights)
    pivot = pivot.loc[weighted_scores.sort_values(ascending=False).index] # Sort hosts by weighted score (highest risk first)

    img_uri = None
    try:
        # Dynamically set figure height based on the number of hosts for better readability
        plt.figure(figsize=(10, min(6, max(4, len(pivot) * 0.4))))
        # Create a custom colormap from white to dark red for the heatmap
        cmap = LinearSegmentedColormap.from_list("custom_red", ['#ffffff', '#fee2e2', '#fecaca', '#ef4444', '#dc2626', '#991b1b'], N=100)
        
        # Generate the heatmap using Seaborn
        sns.heatmap(pivot, annot=True, fmt='d', cmap=cmap, linewidths=1, linecolor='white', 
                    annot_kws={"weight": "bold", "fontsize": 10}, cbar_kws={"label": "Number of Vulnerabilities"})
        
        plt.xlabel('Risk Level', fontsize=10, weight='bold') # X-axis label
        plt.ylabel('Host', fontsize=10, weight='bold')       # Y-axis label
        plt.xticks(fontsize=9, weight='bold')                # X-axis tick font
        plt.yticks(fontsize=9, weight='bold')                # Y-axis tick font
        plt.tight_layout()                                   # Adjust layout
        img = BytesIO()
        plt.savefig(img, format='png', bbox_inches='tight', dpi=300) # Save image to buffer
        plt.close()
        img.seek(0)
        img_uri = base64.b64encode(img.read()).decode('utf-8') # Encode to Base64
    except Exception as e:
        print(f"Error during heatmap generation: {e}")

    return df_clean, img_uri

def process_os_enumeration(df_original_raw):
    """
    Extracts Operating System identification data from the raw DataFrame
    (specifically looking for 'OS Identification' entries) and generates a
    stacked bar chart showing OS distribution per host.

    This function operates on the original raw data, as OS identification is
    informational and should not be filtered by vulnerability-specific rules.

    Args:
        df_original_raw (pd.DataFrame): The raw DataFrame loaded from the CSV.

    Returns:
        tuple: A tuple containing:
            - df_os (pd.DataFrame): The processed DataFrame with OS details.
            - img_uri (str or None): A Base64 encoded string of the PNG image of the chart,
                                     or None if no relevant data is found.
    """
    # Filter for rows specifically identified as 'OS Identification'
    df_os = df_original_raw[df_original_raw['Name'].str.strip() == 'OS Identification'].copy()

    # Check if the 'Plugin_Output' column exists after initial filtering (it should have been renamed)
    if 'Plugin_Output' not in df_os.columns:
        print("Warning: 'Plugin_Output' column not found in OS Identification entries. Cannot generate OS enumeration graph.")
        return pd.DataFrame(), None # Return empty DataFrame and no image if column is missing

    def extract_os(text):
        """
        Helper function to extract the OS name from the 'Plugin_Output' text.
        It looks for specific phrases indicating the OS.
        """
        lines = str(text).splitlines()
        for line in lines:
            if "Remote operating system :" in line:
                return line.split("Remote operating system :", 1)[1].strip()
            if "The remote host is running" in line:
                return line.split("The remote host is running", 1)[1].strip()
        return None

    # Select 'Host' and 'Plugin_Output' columns and remove rows where 'Plugin_Output' is missing
    df_os = df_os[['Host', 'Plugin_Output']].dropna(subset=['Plugin_Output'])

    if df_os.empty:
        print("No OS identification plugin output found after filtering for valid data.")
        return pd.DataFrame(), None

    # Apply the extract_os helper to create a new 'OS Name' column
    df_os['OS Name'] = df_os['Plugin_Output'].apply(extract_os)
    # Remove rows where 'OS Name' could not be extracted and keep only 'Host' and 'OS Name'
    df_os = df_os.dropna(subset=['OS Name'])[['Host', 'OS Name']]

    if df_os.empty:
        print("No valid OS names extracted for enumeration graph.")
        return pd.DataFrame(), None

    # Count occurrences per host/OS pair to prepare for plotting
    count_df = df_os.groupby(['Host', 'OS Name']).size().reset_index(name='Count')
    # Pivot the table to get 'Host' as index and 'OS Name' as columns for stacked bar chart
    pivot_df = count_df.pivot(index='Host', columns='OS Name', values='Count').fillna(0)

    img_uri = None
    if not pivot_df.empty:
        # Apply a modern professional style to the plot
        plt.style.use('seaborn-v0_8-whitegrid')

        # Create the stacked bar chart
        fig, ax = plt.subplots(figsize=(8, max(2.5, len(pivot_df) * 0.4))) # Dynamically size figure
        pivot_df.plot(
            kind='bar',
            stacked=True,
            ax=ax,
            colormap='Set3', # Use a distinct colormap
            edgecolor='black',
            width=0.6 # Width of the bars
        )

        # Set chart labels and grid
        ax.set_title("Operating System Distribution by Host", fontsize=13, pad=12)
        ax.set_xlabel("Host Address", fontsize=11)
        ax.set_ylabel("Number of OS Detections", fontsize=11)
        ax.set_xticklabels(ax.get_xticklabels(), rotation=30, ha='right', fontsize=9) # Rotate x-axis labels
        ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.7) # Add subtle y-grid

        # Position legend outside for better chart visibility
        ax.legend(title="OS Name", bbox_to_anchor=(1.02, 1), loc='upper left', fontsize=9, title_fontsize=10)

        plt.tight_layout() # Adjust layout
        buf = BytesIO()
        plt.savefig(buf, format='png', dpi=300, bbox_inches='tight') # Save image
        plt.close()
        buf.seek(0)
        img_uri = base64.b64encode(buf.read()).decode('utf-8') # Encode to Base64

    return df_os, img_uri

def process_port_data(df_raw_ports_file):
    """
    Processes the raw port enumeration DataFrame to generate a heatmap
    showing open ports for each host. This heatmap indicates which hosts
    have which ports open (1 for open, 0 for closed).

    Args:
        df_raw_ports_file (pd.DataFrame): The raw DataFrame containing port enumeration data.

    Returns:
        tuple: A tuple containing:
            - df_clean (pd.DataFrame): The processed DataFrame with port details.
            - img_uri (str or None): A Base64 encoded string of the PNG image of the heatmap,
                                     or None if no valid data is found.
    """
    # Filter out ports that are '0' and hosts with no data, then make a copy
    df_clean = df_raw_ports_file[df_raw_ports_file['Port'] != 0].dropna(subset=['Host']).copy()
    
    # Convert 'Port' column to numeric type; coerce errors will turn invalid values into NaN
    df_clean['Port'] = pd.to_numeric(df_clean['Port'], errors='coerce')
    df_clean = df_clean.dropna(subset=['Port']) # Remove rows where 'Port' could not be converted
    df_clean['Port'] = df_clean['Port'].astype(int) # Convert 'Port' to integer type

    img_uri = None
    if not df_clean.empty:
        # Create a DataFrame for plotting: unique Host-Port pairs, marked with '1' for presence
        # This will be pivoted to create the Host (columns) vs Port (index) structure.
        heatmap_data_for_plot = df_clean[['Host', 'Port']].drop_duplicates()
        
        # Pivot the table: 'Port' as index (rows), 'Host' as columns, and '1' to indicate an open port
        heatmap_data_for_plot = heatmap_data_for_plot.pivot_table(
            index='Port',
            columns='Host',
            aggfunc=lambda x: 1, # Mark presence (open port) with 1
            fill_value=0        # Fill missing values (closed ports) with 0
        )

        # Define a custom colormap for the heatmap (e.g., light grey for 0, blue for 1)
        cmap = LinearSegmentedColormap.from_list("custom_cmap", ['#f2f2f2', '#6aa9dc'], N=256)
        
        # Dynamically set figure dimensions for the heatmap to fit hosts and ports well
        fig_width = max(10, len(heatmap_data_for_plot.columns) * 0.4)
        fig_height = max(6, len(heatmap_data_for_plot.index) * 0.2) 

        plt.figure(figsize=(fig_width, fig_height))
        
        # Generate the heatmap
        sns.heatmap(heatmap_data_for_plot, annot=False, fmt='d', cmap=cmap, cbar=False, linewidths=0.5, linecolor='black')
        plt.title('Port Enumeration Heatmap') # Set chart title
        plt.xlabel('Host IP') # X-axis label
        plt.ylabel('Port Number') # Y-axis label
        plt.xticks(rotation=90) # Rotate X-axis labels for host IPs
        plt.yticks(rotation=0) # Keep Y-axis labels (port numbers) horizontal
        
        img = BytesIO()
        plt.tight_layout() # Adjust layout
        plt.savefig(img, format='png') # Save image to buffer
        plt.close()
        img.seek(0)
        img_uri = base64.b64encode(img.read()).decode('utf-8') # Encode to Base64
    else:
        print("No valid port data found to generate heatmap.")

    return df_clean, img_uri # Return cleaned DataFrame and image URI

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
    attack_type_uri = generate_attack_type_graph(df_cleaned)
    attack_root_uri = generate_attack_root_matrix(df_cleaned)

    # Return the fully processed DataFrame and all generated graph URIs
    return df_cleaned, risk_breakdown_uri, attack_type_uri, attack_root_uri, heatmap_uri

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
    df_cleaned_for_display, risk_breakdown_uri, attack_type_uri, attack_root_uri, heatmap_uri = \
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
        attack_type_uri=attack_type_uri,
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