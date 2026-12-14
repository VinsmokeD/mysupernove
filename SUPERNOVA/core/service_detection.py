import re
import socket
import time

from core.sanitize import clean_text

def active_probe(ip, port, timeout=1.0):
    """
    Sends specific active payloads to "wake up" services that don't send banners automatically.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))

            # Send specific requests based on the port number
            if port in [80, 443, 8080]:
                s.sendall(b"HEAD / HTTP/1.1\r\nHost: scan\r\n\r\n")
            elif port == 21:
                s.sendall(b"HELP\r\n")
            else:
                # 'Double Tap': Send a blank line to trigger a response from silent ports (like RPC/NFS)
                s.sendall(b"\r\n")
                time.sleep(0.5) # Wait half a second for the service to reply

            return s.recv(1024).decode('utf-8', errors='ignore')
    except (OSError, ValueError, OverflowError):
        return ""

def detect_service_and_version(banner, port=None, target_ip=None):
    """
    Analyzes the banner to identify the service name and extract its exact version.
    Uses a Confidence Level system (Verified vs. Maybe).
    The banner is untrusted input from the remote host, so the returned version
    text is cleaned (no control characters, limited length) before it is used.
    """
    service, version = _detect(banner, port, target_ip)
    return clean_text(service), clean_text(version)

def _detect(banner, port=None, target_ip=None):
    service = "Unknown"
    version = "Unknown"

    # Helper function to clean null bytes and check if the banner is actually empty
    def is_empty(b):
        return not b or not str(b).strip('\x00\r\n\t ')

    # Step 1: Active Probing
    # If the passive banner is empty, try to get a response using the active probe
    if is_empty(banner) and target_ip and port:
        banner = active_probe(target_ip, port)

    # Step 2: Low Confidence (Maybe)
    # If the banner is still empty after probing, make a smart guess based on standard ports
    if is_empty(banner):
        common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 111: "rpcbind", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 995: "POP3S", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy"
        }
        if port in common_ports:
            return f"Unknown (Maybe: {common_ports[port]}?)", "Unknown (No Banner)"
        return service, version

    # Step 3: High Confidence (Verified)
    # We have a valid banner, let's analyze it to find the exact service and version
    banner_upper = str(banner).upper()

    # Check for SSH (the identification string must start the banner, RFC 4253)
    if banner_upper.lstrip().startswith("SSH-"):
        service = "SSH (Verified)"
        # Extract the version number using regular expressions
        match = re.search(r'SSH-\d\.\d-(.+)', str(banner))
        if match:
            version = match.group(1).strip()
        else:
            version = str(banner).split()[0].strip()

    # Check for HTTP/HTTPS Web Servers
    elif "HTTP/" in banner_upper or "SERVER:" in banner_upper:
        service = "HTTP (Verified)" if port != 443 else "HTTPS (Verified)"
        match = re.search(r'Server:\s*(.+)', str(banner), re.IGNORECASE)
        if match:
            version = match.group(1).strip()
        else:
            version = "Web Server Detected"

    # Check for SMTP (Emails) - Checked before FTP because it also uses '220'
    elif "SMTP" in banner_upper or "ESMTP" in banner_upper:
        service = "SMTP (Verified)"
        clean_banner = str(banner).replace("220 ", "").replace("-", " ").strip()
        version = clean_banner.split('\r')[0].split('\n')[0].strip()

    # Check for FTP
    elif "FTP" in banner_upper or re.match(r'220[ -]', str(banner)):
        service = "FTP (Verified)"
        clean_banner = re.sub(r'^220[ -]', '', str(banner)).strip()
        version = clean_banner.split('\r')[0].split('\n')[0].strip()

    # Check for SMB/SAMBA
    elif "SMB" in banner_upper or "SAMBA" in banner_upper:
        service = "SMB (Verified)"
        version = "SMB Service Detected"

    # Check for IMAP (greeting is '* OK ...')
    elif banner_upper.startswith("* OK") or "IMAP" in banner_upper:
        service = "IMAP (Verified)"
        version = str(banner).split('\n')[0].strip()[:50]

    # Check for POP3 (Dovecot, etc.)
    elif banner_upper.startswith("+OK") or "POP3" in banner_upper:
        service = "POP3 (Verified)"
        version = str(banner).split('\n')[0].strip()[:50]

    # Fallback for known ports that sent a banner but didn't match the regex above
    else:
        common_ports = {21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 3306: "MySQL"}
        guessed = common_ports.get(port, "Unknown")
        service = f"{guessed} (Verified)" if guessed != "Unknown" else "Unknown Service (Verified)"
        version = str(banner).split('\n')[0].strip()[:50]

    return service, version
