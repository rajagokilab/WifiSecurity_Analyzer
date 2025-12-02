from django.shortcuts import render, redirect
from django.http import FileResponse
from fpdf import FPDF
import subprocess
import json
import io
import re
import datetime
import socket
import threading
import speedtest  # Requires: pip install speedtest-cli
from mac_vendor_lookup import MacLookup # Requires: pip install mac-vendor-lookup
from .models import ScanLog

# ==========================================
# 1. ADVANCED HELPER FUNCTIONS
# ==========================================

def get_band_from_channel(channel_str):
    """Converts channel number to Frequency Band."""
    try:
        ch = int(channel_str)
        if 1 <= ch <= 14: return "2.4 GHz"
        elif 36 <= ch <= 173: return "5 GHz"
        else: return "Unknown"
    except: return "Unknown"

def get_vendor_from_mac(mac_address):
    """Look up manufacturer from MAC address OUI."""
    if not mac_address or "ff-ff" in mac_address.lower():
        return "Generic / Virtual"
    try:
        # Standardize format (XX-XX-XX to XX:XX:XX)
        mac_clean = mac_address.replace("-", ":")
        return MacLookup().lookup(mac_clean)
    except:
        # Fallback for local/randomized MACs
        return "Unknown Vendor"

def scan_device_ports(ip):
    """
    Active Recon: Checks specific ports to identify device roles.
    (Fast scan with short timeouts)
    """
    roles = []
    # Key ports: 22(SSH), 80(HTTP), 443(HTTPS), 3389(RDP), 53(DNS), 631(IPP/Print)
    ports_to_check = {
        22: "SSH/Linux",
        80: "Web Server",
        443: "Secure Web",
        445: "SMB/Windows",
        3389: "RDP/Windows",
        631: "Printer",
        53: "DNS/Router"
    }
    
    for port, label in ports_to_check.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.15) # Very fast timeout to prevent hanging
            result = s.connect_ex((ip, port))
            if result == 0:
                roles.append(label)
            s.close()
        except:
            pass
            
    if not roles: return "Unknown Device"
    return ", ".join(roles[:2]) # Return top 2 roles

def perform_speed_test():
    """Runs a bandwidth test (Download/Upload)."""
    try:
        st = speedtest.Speedtest()
        st.get_best_server()
        download_speed = st.download() / 1_000_000 # Convert bits to Mbps
        upload_speed = st.upload() / 1_000_000
        ping = st.results.ping
        return round(download_speed, 2), round(upload_speed, 2), round(ping, 1)
    except:
        return 0, 0, 0

def check_password_strength(password):
    score = 0
    feedback = []
    if len(password) >= 12: score += 1
    else: feedback.append("Too short (<12 chars)")
    if re.search(r"[A-Z]", password): score += 1
    else: feedback.append("No uppercase letters")
    if re.search(r"[0-9]", password): score += 1
    else: feedback.append("No numbers")
    if re.search(r"[!@#$%^&*]", password): score += 1
    else: feedback.append("No special characters")
    return score, feedback

def get_current_connected_ssid():
    """Returns the SSID of the network the device is currently connected to."""
    try:
        output = subprocess.check_output(
            ["netsh", "wlan", "show", "interfaces"], 
            encoding='cp850', errors='ignore'
        )
        for line in output.split('\n'):
            line = line.strip()
            if line.startswith("SSID") and ":" in line:
                if "BSSID" not in line:
                    return line.split(":")[1].strip()
    except:
        pass
    return None

# ==========================================
# 2. SCANNER ENGINES
# ==========================================

def scan_wifi_networks():
    networks = []
    try:
        output = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"], 
            encoding='cp850', errors='ignore'
        )
        current_network = {}
        
        # Helper to push network to list
        def save_network(net):
            if net:
                # Add default risk analysis if missing
                if 'status' not in net: net['status'] = "UNKNOWN"
                networks.append(net)

        for line in output.split('\n'):
            line = line.strip()
            
            if line.startswith("SSID"):
                save_network(current_network)
                current_network = {}
                parts = line.split(":", 1)
                current_network['ssid'] = parts[1].strip() if len(parts) > 1 else "Unknown"
            
            elif line.startswith("Authentication"):
                auth = line.split(":")[1].strip()
                current_network['security'] = auth
                
                # --- SECURITY ANALYSIS ---
                if "WPA3" in auth:
                    current_network['status'] = "SECURE"
                    current_network['vuln'] = "None (Latest Std)"
                elif "Open" in auth:
                    current_network['status'] = "DANGER"
                    current_network['vuln'] = "No Encryption"
                elif "WEP" in auth:
                    current_network['status'] = "CRITICAL"
                    current_network['vuln'] = "Obsolete Protocol"
                elif "WPA2" in auth:
                    current_network['status'] = "SECURE"
                    current_network['vuln'] = "Standard"
                else:
                    current_network['status'] = "RISKY"
                    current_network['vuln'] = "Legacy/Mixed"

            elif line.startswith("Signal"):
                sig_str = line.split(":")[1].strip()
                current_network['signal'] = sig_str
                
                try: sig_int = int(sig_str.replace("%", ""))
                except: sig_int = 0
                
                if sig_int > 85: current_network['exposure'] = "HIGH (Bleeds walls)"
                elif sig_int > 50: current_network['exposure'] = "MED (Room coverage)"
                else: current_network['exposure'] = "LOW (Contained)"

            elif line.startswith("Channel"):
                ch = line.split(":")[1].strip()
                current_network['channel'] = ch
                current_network['band'] = get_band_from_channel(ch)
            
            elif line.startswith("BSSID"):
                # Use Advanced Vendor Lookup
                mac = line.split(":")[1].strip()
                current_network['vendor'] = get_vendor_from_mac(mac)

        save_network(current_network)
    except Exception as e:
        print(f"Scanning Error: {e}")
        
    return networks

def scan_connected_devices():
    """
    Scans for devices using Active Ping Sweep + ARP Table + Port Scan.
    """
    devices = []
    subnet_prefix = ""
    my_ip = ""

    # 1. Determine Local IP & Subnet
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        my_ip = s.getsockname()[0]
        s.close()
        ip_parts = my_ip.split(".")
        subnet_prefix = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}."
        
        devices.append({'ip': my_ip, 'mac': 'THIS DEVICE', 'type': 'Host (You)', 'vendor': 'Localhost'})
    except:
        return []

    # 2. Multi-threaded Ping Sweep
    def ping_device(ip):
        # Fast ping (100ms timeout)
        subprocess.run(f"ping -n 1 -w 100 {ip}", shell=True, stdout=subprocess.DEVNULL)

    threads = []
    # Limit range for speed demo (or loop 1-255 for full scan)
    for i in range(1, 255): 
        target_ip = f"{subnet_prefix}{i}"
        if target_ip == my_ip: continue
        t = threading.Thread(target=ping_device, args=(target_ip,))
        t.start()
        threads.append(t)

    for t in threads: t.join()

    # 3. Parse ARP Table & Fingerprint
    try:
        output = subprocess.check_output(["arp", "-a"], encoding='cp850', errors='ignore')
        for line in output.split('\n'):
            line = line.strip()
            if line.lower().startswith("interface"): continue

            if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", line):
                parts = line.split()
                if len(parts) >= 3:
                    ip, mac, d_type = parts[0], parts[1], parts[2]
                    
                    if ip.startswith(subnet_prefix) and ip != my_ip:
                        # Filter Multicast
                        if not ip.startswith("224") and not ip.startswith("239") and "ff-ff" not in mac:
                            
                            # Advanced Fingerprinting
                            vendor = get_vendor_from_mac(mac)
                            role = scan_device_ports(ip)
                            
                            devices.append({
                                'ip': ip, 
                                'mac': mac, 
                                'type': role, # Now shows "Web Server", "Printer" etc.
                                'vendor': vendor
                            })
    except:
        pass
    return devices

# ==========================================
# 3. MAIN DASHBOARD VIEW
# ==========================================
def home(request):
    wifi_data = []
    connected_devices = []
    password_result = None
    speed_data = None
    
    stats = {'total': 0, 'secure': 0, 'risky': 0, 'danger': 0}
    chart_ssids, chart_signals, chart_channels = [], [], {}
    current_connected_ssid = get_current_connected_ssid()

    # --- PROCESS CHART DATA HELPER ---
    def process_data(networks_list):
        for net in networks_list:
            net['is_connected'] = (net.get('ssid') == current_connected_ssid)
            status = net.get('status', 'UNKNOWN')
            stats['total'] += 1
            if 'SECURE' in status: stats['secure'] += 1
            elif 'RISKY' in status: stats['risky'] += 1
            elif 'DANGER' in status or 'CRITICAL' in status: stats['danger'] += 1

            if len(chart_ssids) < 12: # Limit chart to top 12
                chart_ssids.append(net.get('ssid', 'Unknown'))
                try: sig = int(str(net.get('signal', '0')).replace('%', ''))
                except: sig = 0
                chart_signals.append(sig)
            
            ch = net.get('channel', '?')
            chart_channels[ch] = chart_channels.get(ch, 0) + 1

    # --- HANDLER: POST REQUESTS ---
    if request.method == 'POST':
        # 1. Full Scan
        if 'scan_btn' in request.POST:
            wifi_data = scan_wifi_networks()
            connected_devices = scan_connected_devices()
            process_data(wifi_data)
            
            # Log to DB
            for net in wifi_data:
                try: sig_int = int(str(net.get('signal', '0')).replace('%', ''))
                except: sig_int = 0
                ScanLog.objects.create(
                    ssid=net.get('ssid'), signal=sig_int, security=net.get('security'),
                    status=net.get('status'), channel=net.get('channel')
                )
            # Store devices in session temporarily for display
            request.session['last_devices'] = connected_devices 
        
        # 2. Password Audit
        elif 'pass_test_btn' in request.POST:
            pwd = request.POST.get('password_input', '')
            score, feedback = check_password_strength(pwd)
            password_result = {'score': score, 'feedback': feedback, 'input': pwd}
            
            # Reload existing data to not lose view
            last_log = ScanLog.objects.last()
            if last_log:
                # (Simplified logic: usually you'd re-query recent logs)
                pass 

        # 3. Speed Test (New Feature)
        elif 'speed_test_btn' in request.POST:
            dl, ul, ping = perform_speed_test()
            speed_data = {'dl': dl, 'ul': ul, 'ping': ping}

    # --- HANDLER: GET REQUEST (Load/Refresh) ---
    if not wifi_data:
        # Load from DB or Session if empty
        last_log = ScanLog.objects.last()
        if last_log:
            last_time = last_log.timestamp
            # Get logs from the last scan batch (approx same minute)
            recent_logs = ScanLog.objects.filter(
                timestamp__date=last_time.date(), 
                timestamp__hour=last_time.hour, 
                timestamp__minute=last_time.minute
            )
            seen_ssids = set()
            for log in recent_logs:
                if log.ssid not in seen_ssids:
                    seen_ssids.add(log.ssid)
                    wifi_data.append({
                        'ssid': log.ssid, 'signal': log.signal, 'security': log.security,
                        'status': log.status, 'channel': log.channel, 'exposure': "Calculated",
                        'vuln': "Standard" if "SECURE" in log.status else "Vulnerable"
                    })
            process_data(wifi_data)
            
        # Retrieve devices from session if available
        connected_devices = request.session.get('last_devices', [])

    context = {
        'network_list': wifi_data, 
        'device_list': connected_devices, 
        'stats': stats,
        'password_result': password_result,
        'speed_data': speed_data,
        'chart_ssids_json': json.dumps(chart_ssids),
        'chart_signals_json': json.dumps(chart_signals), 
        'chart_channels_keys': json.dumps(list(chart_channels.keys())),
        'chart_channels_values': json.dumps(list(chart_channels.values())),
        'current_connected_ssid': current_connected_ssid
    }
    return render(request, 'dashboard/index.html', context)

# ==========================================
# 4. HISTORY VIEW
# ==========================================
def scan_history(request):
   logs = ScanLog.objects.all().order_by('-timestamp')[:100] # Limit to last 100 for performance
   return render(request, 'dashboard/history.html', {'logs': logs})

# ==========================================
# 5. SETTINGS VIEW
# ==========================================
def settings_view(request):
    msg = None
    if request.method == 'POST':
        if 'clear_history_btn' in request.POST:
            ScanLog.objects.all().delete()
            msg = "History Cleared Successfully."
            
        if 'save_settings_btn' in request.POST:
            new_name = request.POST.get('auditor_name', 'CyberSec Analyzer')
            request.session['auditor_name'] = new_name
            msg = "Settings Saved."

    log_count = ScanLog.objects.count()
    current_auditor = request.session.get('auditor_name', 'CyberSec Analyzer')
    
    return render(request, 'dashboard/settings.html', {
        'log_count': log_count,
        'current_auditor': current_auditor,
        'message': msg
    })

# ==========================================
# 6. ADVANCED REPORT GENERATOR
# ==========================================
def generate_pdf(request):
    # 1. GET DATA
    wifi_data = scan_wifi_networks()
    devices = scan_connected_devices()
    auditor_name = request.session.get('auditor_name', 'CyberSec Analyzer')
    
    # Sort Wi-Fi by Signal strength
    wifi_data.sort(key=lambda x: int(str(x.get('signal', '0')).replace('%','')), reverse=True)

    # 2. CALCULATE STATS
    total_net = len(wifi_data)
    risky_net = sum(1 for n in wifi_data if 'RISKY' in n.get('status', ''))
    danger_net = sum(1 for n in wifi_data if 'DANGER' in n.get('status', '') or 'CRITICAL' in n.get('status', ''))
    secure_net = sum(1 for n in wifi_data if 'SECURE' in n.get('status', ''))
    
    # 3. SETUP PDF
    pdf = FPDF()
    pdf.set_auto_page_break(auto=False) # Important: We control the page breaks
    
    # ==========================
    # PAGE 1: WI-FI & OVERVIEW
    # ==========================
    pdf.add_page()
    
    # Header
    pdf.set_font("Arial", "B", 18)
    pdf.set_fill_color(30, 30, 47) # Dark Blue
    pdf.set_text_color(255, 255, 255) # White
    pdf.cell(0, 15, "  WI-FI SECURITY AUDIT REPORT", 0, 1, 'L', True)
    
    # Sub-header info
    pdf.set_font("Arial", "", 10)
    pdf.set_text_color(0, 0, 0)
    pdf.ln(3)
    pdf.cell(100, 6, f"Auditor: {auditor_name}")
    pdf.cell(0, 6, f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}", 0, 1, 'R')
    pdf.line(10, 32, 200, 32)
    
    # Executive Summary Box
    pdf.ln(5)
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "1. Executive Summary", 0, 1)
    pdf.set_font("Arial", "", 9)
    summary_text = (
        f"A total of {total_net} networks were detected. "
        f"{danger_net} networks were identified as CRITICAL/DANGER, posing immediate security risks. "
        f"{risky_net} networks are marked as WARNING. "
        f"Only {secure_net} networks are using the modern WPA2/WPA3 standards. "
        "Immediate action is recommended for networks labeled DANGER."
    )
    pdf.multi_cell(0, 5, summary_text)
    
    # Visual Stats Row
    pdf.ln(5)
    pdf.set_font("Arial", "B", 10)
    pdf.cell(45, 10, f"TOTAL FOUND: {total_net}", 1, 0, 'C')
    pdf.set_text_color(0, 128, 0) # Green
    pdf.cell(45, 10, f"SECURE: {secure_net}", 1, 0, 'C')
    pdf.set_text_color(255, 140, 0) # Orange
    pdf.cell(45, 10, f"WARNING: {risky_net}", 1, 0, 'C')
    pdf.set_text_color(200, 0, 0) # Red
    pdf.cell(45, 10, f"CRITICAL: {danger_net}", 1, 1, 'C')
    pdf.set_text_color(0, 0, 0) # Reset
    
    # Wi-Fi Table
    pdf.ln(8) # Extra spacing before table
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "2. Wireless Network Analysis (Top Signals)", 0, 1)
    
    # Table Header
    pdf.set_font("Arial", "B", 9) # Increased from 8
    pdf.set_fill_color(230, 230, 230)
    # Adjusted column widths
    pdf.cell(60, 8, "SSID (Name)", 1, 0, 'L', True)
    pdf.cell(15, 8, "Band", 1, 0, 'C', True)
    pdf.cell(15, 8, "Sig %", 1, 0, 'C', True)
    pdf.cell(40, 8, "Encryption", 1, 0, 'L', True)
    pdf.cell(30, 8, "Vendor", 1, 0, 'L', True)
    pdf.cell(30, 8, "Status", 1, 1, 'C', True)
    
    # Table Body
    pdf.set_font("Arial", "", 9) # Increased from 8
    
    # UPDATE: Show up to 25 networks (was 18) to fill page
    row_height = 8 # Increased from 6
    
    for net in wifi_data[:25]: 
        band = get_band_from_channel(net.get('channel', '0'))
        vendor = net.get('vendor', 'Unknown')[:15]
        
        status = net['status']
        if 'DANGER' in status: pdf.set_text_color(200, 0, 0)
        elif 'SECURE' in status: pdf.set_text_color(0, 128, 0)
        else: pdf.set_text_color(0, 0, 0)

        pdf.cell(60, row_height, net['ssid'][:30], 1)
        pdf.cell(15, row_height, band, 1, 0, 'C')
        pdf.cell(15, row_height, str(net.get('signal','0')), 1, 0, 'C')
        pdf.cell(40, row_height, net.get('security', '')[:20], 1)
        pdf.cell(30, row_height, vendor, 1)
        pdf.cell(30, row_height, status, 1, 1, 'C')
        
    pdf.set_text_color(0,0,0)
    
    # "Hidden items" note - moved to fill bottom if needed
    if len(wifi_data) > 25:
        pdf.ln(2)
        pdf.set_font("Arial", "I", 8)
        pdf.cell(0, 6, f"... and {len(wifi_data) - 25} other weaker networks not shown.", 0, 1, 'C')
    else:
        # If list is short, add a "End of Page 1" filler
        pdf.ln(10)
        pdf.set_font("Arial", "I", 8)
        pdf.set_text_color(150, 150, 150)
        pdf.cell(0, 6, "-- Detailed Analysis Continues on Page 2 --", 0, 1, 'C')

    # Footer Page 1
    pdf.set_y(-15)
    pdf.set_font("Arial", "I", 8)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 10, "Page 1 of 2 - Wireless Audit", 0, 0, 'C')

    # ==========================
    # PAGE 2: DEVICES & RISKS
    # ==========================
    pdf.add_page()
    
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "3. Connected Devices (Fingerprinting)", 0, 1)
    
    if devices:
        pdf.set_font("Arial", "B", 9)
        pdf.set_fill_color(230, 230, 230)
        pdf.cell(35, 8, "IP Address", 1, 0, 'L', True)
        pdf.cell(40, 8, "MAC Address", 1, 0, 'L', True)
        pdf.cell(50, 8, "Vendor", 1, 0, 'L', True)
        pdf.cell(65, 8, "Identified Role / Ports", 1, 1, 'L', True)
        
        pdf.set_font("Arial", "", 9)
        # Top 15 devices
        for dev in devices[:15]:
            pdf.cell(35, 8, dev['ip'], 1)
            pdf.cell(40, 8, dev['mac'], 1)
            pdf.cell(50, 8, dev.get('vendor', 'Unknown')[:25], 1)
            pdf.cell(65, 8, dev.get('type', 'Unknown'), 1, 1)
    else:
        pdf.set_font("Arial", "I", 10)
        pdf.cell(0, 8, "No external devices detected in this subnet scan.", 1, 1)

    pdf.ln(8)

    # Detailed Vulnerabilities
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "4. Detected Vulnerabilities & Risks", 0, 1)
    pdf.set_font("Arial", "", 10)
    
    risks_found = False
    open_nets = [n['ssid'] for n in wifi_data if 'Open' in n.get('security', '')]
    if open_nets:
        risks_found = True
        pdf.set_text_color(200, 0, 0)
        pdf.multi_cell(0, 6, f"[CRITICAL] Unencrypted Open Networks: {', '.join(open_nets[:5])}")
        pdf.set_text_color(0, 0, 0)
        pdf.multi_cell(0, 6, "Risk: Traffic can be intercepted. Passwords and data are not safe.")
        pdf.ln(2)

    wep_nets = [n['ssid'] for n in wifi_data if 'WEP' in n.get('security', '')]
    if wep_nets:
        risks_found = True
        pdf.set_text_color(200, 0, 0)
        pdf.multi_cell(0, 6, f"[CRITICAL] Obsolete WEP Encryption: {', '.join(wep_nets[:5])}")
        pdf.set_text_color(0, 0, 0)
        pdf.multi_cell(0, 6, "Risk: WEP can be cracked easily. Upgrade hardware immediately.")
        pdf.ln(2)
        
    if not risks_found:
        pdf.set_text_color(0, 128, 0)
        pdf.cell(0, 8, "No high-level critical vulnerabilities (Open/WEP) detected.", 0, 1)
        pdf.set_text_color(0, 0, 0)

    pdf.ln(5)

    # Recommendations
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "5. Remediation Plan", 0, 1)
    pdf.set_font("Arial", "", 10)
    
    recs = [
        "1. HARDWARE: Decommission any routers using WEP or WPA (TKIP).",
        "2. CONFIG: Hide SSIDs for critical internal networks.",
        "3. PORTS: Ensure devices with port 22/3389 are behind a firewall/VPN.",
        "4. PASSWORD: Rotate Wi-Fi passwords every 90 days. Use WPA3.",
        "5. GUEST: Isolate Guest Wi-Fi on a separate VLAN."
    ]
    for r in recs:
        pdf.cell(0, 7, r, 0, 1)

    # Signatures
    pdf.ln(15)
    pdf.set_draw_color(150, 150, 150)
    pdf.line(10, 260, 80, 260)
    pdf.set_font("Arial", "I", 8)
    pdf.text(10, 264, "Authorized Signature")
    
    pdf.line(120, 260, 190, 260)
    pdf.text(120, 264, "Date of Review")

    # Footer Page 2
    pdf.set_y(-15)
    pdf.set_font("Arial", "I", 8)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 10, "Page 2 of 2 - End of Report", 0, 0, 'C')

    # OUTPUT
    buffer = io.BytesIO()
    pdf_output = pdf.output(dest='S').encode('latin-1') 
    buffer.write(pdf_output)
    buffer.seek(0)
    return FileResponse(buffer, as_attachment=True, filename=f"Audit_Report_Full_{datetime.datetime.now().strftime('%Y%m%d')}.pdf")


