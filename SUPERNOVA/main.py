#!/usr/bin/env python3
import argparse
import sys
import os
import ipaddress
import json
import re
import socket
import tempfile

# Add the current directory to the system path to ensure the 'core' module imports correctly
current_dir = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, current_dir)

from core.scanner import run_scan
from core.sanitize import clean_text
from checks.network_checks import check_ftp, check_smb, check_telnet, check_rdp
from checks.web_checks import check_http, check_security_headers

def print_banner():    
    # Define ANSI color codes for a professional terminal appearance
    CYAN = "\033[96m"
    RED = "\033[91m"
    WHITE = "\033[97m"
    YELLOW = "\033[93m"
    RESET = "\033[0m"

    ascii_art = r"""
    _____ _    _ _____  ______ _____  _   _  ______     __      
   / ____| |  | |  __ \|  ____|  __ \| \ | |/ __ \ \    / /\      
  | (___ | |  | | |__) | |__  | |__) |  \| | |  | \ \  / /  \     
   \___ \| |  | |  ___/|  __| |  _  /| . ` | |  | |\ \/ / /\ \    
   ____) | |__| | |    | |____| | \ \| |\  | |__| | \  / ____ \   
  |_____/ \____/|_|    |______|_|  \_\_| \_|\____/   \/_/    \_\  
    """
    
    print(CYAN + ascii_art + RESET)
    print(f"    {RED}[+] {WHITE}Internal Vulnerability Scanner Core{RESET}")

# Largest scope accepted in one run (a /16). Bigger ranges are almost always a typo.
MAX_HOSTS = 65536

# Hostnames may only contain these characters (RFC 1123); anything else is rejected
HOSTNAME_PATTERN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")

class TargetError(ValueError):
    """Raised when the target is invalid or outside the allowed scope."""

def _parse_network(target_str):
    """Turns an IP, a CIDR range or a hostname into an ip_network object."""
    if '/' in target_str:
        try:
            return ipaddress.ip_network(target_str, strict=False)
        except ValueError:
            raise TargetError(f"Invalid CIDR range '{target_str}'.")
    try:
        return ipaddress.ip_network(ipaddress.ip_address(target_str))
    except ValueError:
        pass

    # Not an IP: treat it as a hostname and resolve it to one IPv4 address
    if not HOSTNAME_PATTERN.match(target_str):
        raise TargetError(f"Invalid target '{target_str}'. Use an IP, a CIDR range or a hostname.")
    try:
        infos = socket.getaddrinfo(target_str, None, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise TargetError(f"Could not resolve hostname '{target_str}' to an IPv4 address.")
    resolved = infos[0][4][0]
    print(f"\033[94m[*] {target_str} resolved to {resolved}\033[0m")
    return ipaddress.ip_network(resolved)

def is_internal_network(network):
    """True if every address in the range is private, loopback or link-local."""
    return network.is_private or network.is_loopback or network.is_link_local

def get_ips_from_target(target_str, allow_public=False, max_hosts=MAX_HOSTS):
    """
    Parses the user's target input (IP, CIDR or hostname) and enforces scope rules:
    - IPv4 only (the scanner uses IPv4 sockets)
    - no multicast, reserved, unspecified (0.0.0.0/8) addresses
    - at most max_hosts addresses
    - only private/internal ranges unless allow_public is True
    Returns a list of IP strings, or raises TargetError with a readable message.
    """
    target_str = (target_str or "").strip()
    if not target_str:
        raise TargetError("Empty target.")

    network = _parse_network(target_str)

    if network.version != 4:
        raise TargetError("IPv6 targets are not supported yet.")
    if (network.is_multicast or network.is_reserved or network.is_unspecified
            or network.overlaps(ipaddress.ip_network("0.0.0.0/8"))):
        raise TargetError(f"'{network}' is a multicast, reserved or unspecified range and cannot be scanned.")
    if network.num_addresses > max_hosts:
        raise TargetError(f"'{network}' has {network.num_addresses} addresses; the limit is {max_hosts} (a /16). "
                          "Split it into smaller ranges.")
    if not is_internal_network(network):
        if not allow_public:
            raise TargetError(f"'{network}' is not a private/internal range. SUPERNOVA only scans internal lab "
                              "networks by default. If you are authorised to test it, add --allow-public.")
        print(f"\033[93m[!] WARNING: {network} includes public addresses. Make sure you have written "
              "permission to scan it.\033[0m")

    ips = [str(ip) for ip in network.hosts()]
    # Older Python versions return no hosts for a /32 or /31
    if not ips:
        ips = [str(ip) for ip in network]
    return ips

def _parse_port_number(text):
    port = int(text.strip())
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} is outside 1-65535")
    return port

def parse_ports(port_arg):
    """
    Translates the user's port input into a sorted list of unique integers.
    Supports predefined lists, ranges, comma-separated values and mixes like '22,80,8000-8100'.
    Exits with an error message on invalid input.
    """
    # Predefined common port lists
    top_15 = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080]
    top_100 = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157]

    # Default to top 15 if no argument is provided
    if not port_arg:
        return top_15
        
    port_arg = port_arg.lower().strip()
    
    # Handle specific string commands
    if port_arg == 'all' or port_arg == '-':
        return list(range(1, 65536))
    elif port_arg == 'top100':
        return top_100

    # Handle comma-separated ports and ranges (e.g., 22,80,443 or 1-1000)
    ports = set()
    try:
        for item in port_arg.split(','):
            item = item.strip()
            if '-' in item:
                start_text, end_text = item.split('-', 1)
                start, end = _parse_port_number(start_text), _parse_port_number(end_text)
                if start > end:
                    raise ValueError(f"range {item} starts after it ends")
                ports.update(range(start, end + 1))
            else:
                ports.add(_parse_port_number(item))
    except ValueError as e:
        print(f"\033[91m[!] Error: Invalid ports '{port_arg}' ({e}). Use e.g. 22,80,443 or 1-1000.\033[0m")
        sys.exit(1)
    return sorted(ports)

def positive_timeout(value):
    """argparse type: a timeout greater than 0 and at most 60 seconds."""
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a number")
    if not 0 < number <= 60:
        raise argparse.ArgumentTypeError("must be greater than 0 and at most 60 seconds")
    return number

def thread_count(value):
    """argparse type: number of parallel port probes, 1 to 500."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a whole number")
    if not 1 <= number <= 500:
        raise argparse.ArgumentTypeError("must be between 1 and 500")
    return number

def parse_arguments():
    """
    Sets up the CLI arguments using argparse.
    Defines flags for targets, ports, speed, and specific security modules.
    """
    parser = argparse.ArgumentParser(
        description="SUPERNOVA Internal Vulnerability Scanner (authorised lab networks only)",
        usage="supernova -t <TARGET_IP_CIDR_OR_HOSTNAME> [options]"
    )
    
    parser.add_argument("-t", "--target", dest="target", required=True, 
                        help="Target IP, subnet CIDR or hostname (e.g., 192.168.1.1, 192.168.1.0/24, lab-dc01)")
    
    parser.add_argument("-p", "--ports", dest="ports", 
                        help="Ports to scan: 'top100', 'all', '1-1000', '22,80' or '22,8000-8100' (Default: top 15)")
    
    parser.add_argument("--speed", dest="speed", type=positive_timeout, default=1.0, 
                        help="Timeout in seconds per port and per ping (default: 1.0).")

    parser.add_argument("--threads", dest="threads", type=thread_count, default=50,
                        help="Parallel port probes per host (default: 50, max: 500).")

    parser.add_argument("-o", "--output", dest="output", default="report.json", 
                        help="Output JSON file name (default: report.json).")

    parser.add_argument("--no-ping", "-Pn", dest="no_ping", action="store_true",
                        help="Skip the ping check and treat every host as up (for hosts that block ICMP).")

    parser.add_argument("--allow-public", dest="allow_public", action="store_true",
                        help="Allow targets outside private/internal ranges. Only with written permission.")

    # Security check flags
    parser.add_argument("--all", action="store_true", help="Run all security checks")
    parser.add_argument("--ftp", action="store_true", help="Run FTP checks only")
    parser.add_argument("--smb", action="store_true", help="Run SMB checks only")
    parser.add_argument("--http", action="store_true", help="Run HTTP checks only")
    parser.add_argument("--telnet", action="store_true", help="Run Telnet checks only")
    parser.add_argument("--rdp", action="store_true", help="Run RDP checks only")

    return parser.parse_args()

# Which check functions run for each flag, the ports they always cover, and the
# service names (from service detection) that also send a port to them.
CHECK_PLAN = [
    ("ftp", "FTP", {21}, ("FTP",), (check_ftp,)),
    ("smb", "SMB", {445}, ("SMB",), (check_smb,)),
    ("http", "HTTP", {80, 8000, 8008, 8080, 8081, 8888}, ("HTTP", "HTTP-Proxy"), (check_http, check_security_headers)),
    ("telnet", "Telnet", {23}, ("Telnet",), (check_telnet,)),
    ("rdp", "RDP", {3389}, ("RDP",), (check_rdp,)),
]

def _service_matches(service, names):
    service = str(service).upper()
    for name in names:
        name = name.upper()
        if service.startswith(name + " (") or f"(MAYBE: {name}?)" in service:
            return True
    return False

def select_ports(host_ports, default_ports, service_names):
    """Open ports that a check should look at: its usual ports plus any port where that service was detected."""
    return sorted({entry["port"] for entry in host_ports
                   if entry["port"] in default_ports or _service_matches(entry.get("service", ""), service_names)})

def write_report(path, data):
    """
    Writes the JSON report safely: to a private (0600) temp file in the same
    folder, then renamed over the target. The report lists internal hosts and
    the local user name, so other users should not be able to read it, and the
    rename replaces a planted symlink instead of writing through it.
    """
    path = os.path.abspath(path)
    fd, tmp_path = tempfile.mkstemp(prefix=".supernova-", suffix=".json", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as json_file:
            json.dump(data, json_file, indent=4)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return path

def main():
    """
    The main entry point of the script. Orchestrates parsing, scanning, and saving results.
    """
    print_banner()
    
    # Show a helpful tip if the user runs the tool without arguments
    if len(sys.argv) == 1:
        print("\033[93m[!] Missing required arguments.\033[0m")
        print("\033[97m[*] Tip: Type \033[96msupernova -h\033[0m \033[97mto see the help menu.\033[0m\n")
        sys.exit(1)    
        
    args = parse_arguments()
    
    # Validate the target and make sure it is inside the allowed scope
    try:
        target_ips = get_ips_from_target(args.target, allow_public=args.allow_public)
    except TargetError as e:
        print(f"\033[91m[!] Error: {clean_text(e)}\033[0m")
        sys.exit(1)
        
    # Process the requested ports
    target_ports = parse_ports(args.ports)
    
    print(f"\033[94m[*] Preparing to scan {len(target_ports)} ports on {len(target_ips)} host(s)...\033[0m")

    # Determine which security checks to run based on CLI flags
    selected_checks = [plan for plan in CHECK_PLAN if args.all or getattr(args, plan[0])]

    try:
        # Execute the core scanning engine
        scan_results = run_scan(target_ips=target_ips, scope_name=args.target, ports_to_scan=target_ports,
                                timeout_sec=args.speed, skip_ping=args.no_ping, max_threads=args.threads)
        
        # Step 5 (Optional): Run security checks if any check flags were provided
        if selected_checks:
            print(f"\n\033[96m[*] Running Security Checks...\033[0m")
            
            for ip in target_ips:
                # Only run checks on hosts that are UP
                host_data = scan_results.get("hosts", {}).get(ip, {})
                if host_data.get("status") != "up":
                    continue
                
                host_ports = host_data.get("ports", [])
                check_results = []

                for _flag, label, default_ports, service_names, check_functions in selected_checks:
                    ports = select_ports(host_ports, default_ports, service_names)
                    if not ports:
                        print(f"  [{ip}] No open {label} port found, skipping {label} checks.")
                        continue
                    for port in ports:
                        for check in check_functions:
                            print(f"  [{ip}] Running {check.__name__} on port {port}...")
                            check_results.append(check(ip, port))
                
                # Add check results to the scan report
                if check_results:
                    scan_results["hosts"][ip]["security_checks"] = check_results
                    
                    # Print summary
                    vuln_count = sum(1 for c in check_results if c.get("vulnerable"))
                    print(f"\n  \033[93m[!] {ip}: {vuln_count} vulnerability/misconfig found out of {len(check_results)} checks.\033[0m")
                    for c in check_results:
                        status_color = "\033[91m" if c.get("vulnerable") else "\033[92m"
                        vuln_label = "VULNERABLE" if c.get("vulnerable") else "OK"
                        print(f"    {status_color}[{vuln_label}]\033[0m {clean_text(c.get('service', 'N/A'))} "
                              f"({c.get('port')}): {clean_text(c.get('description', 'N/A'))}")
        
        # Save the results to the specified JSON file for reporting
        try:
            saved_path = write_report(args.output, scan_results)
        except OSError as e:
            print(f"\n\033[91m[!] Could not write report to {args.output}: {e}\033[0m")
            sys.exit(1)
            
        print(f"\n\033[92m[+] Scan report successfully saved to: {saved_path}\033[0m")

    # Handle Ctrl+C gracefully without throwing messy errors
    except KeyboardInterrupt:
        print(f"\n\033[93m[!] Scan interrupted by user. No report was written. Exiting...\033[0m")
        sys.exit(130)

if __name__ == "__main__":
    main()
