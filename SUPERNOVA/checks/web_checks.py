import socket

from core.sanitize import clean_text

def read_http_head(sock, max_bytes=16384):
    """
    Reads from the socket until the end of the HTTP headers (a blank line), the
    connection closes, or max_bytes is reached. One recv() is not enough because
    headers can arrive in several TCP packets.
    """
    data = b""
    while len(data) < max_bytes and b"\r\n\r\n" not in data:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    return data.split(b"\r\n\r\n", 1)[0].decode('utf-8', errors='ignore')

def check_http(target: str, port: int = 80) -> dict:
    """
    Checks HTTP service and grabs banner.
    """
    result = {
        "service": "HTTP",
        "port": port,
        "status": "Closed",
        "vulnerable": False,
        "description": "Port is closed"
    }

    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        code = s.connect_ex((target, port))
        
        if code == 0:
            result["status"] = "Open"
            
            # Send simple HTTP GET
            request = f"GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            s.sendall(request.encode())
            
            response = read_http_head(s)

            # A plain-text HTTP answer is the evidence. A TLS port (HTTPS) does not
            # answer a plain request with 'HTTP/', so it is not flagged.
            if not response.startswith("HTTP/"):
                result["description"] = "Port open but no plain HTTP response (may be HTTPS or another protocol)."
                return result
            
            # Extract Server header if present
            server_header = "Unknown"
            status_line = clean_text(response.split('\r\n')[0])
            
            for line in response.split('\r\n'):
                if line.lower().startswith('server:'):
                    server_header = clean_text(line.split(':', 1)[1])
                    break
            
            result["banner"] = server_header
            result["vulnerable"] = True
            result["description"] = (f"HTTP Server found: {server_header}. Status: {status_line}"
                                     " - Unencrypted HTTP service detected.")
            
    except Exception as e:
        result["error"] = str(e)
    finally:
        if s:
            s.close()

    return result

def check_security_headers(target: str, port: int = 80) -> dict:
    """
    Checks for missing security headers.
    """
    result = {
        "service": "HTTP Headers",
        "port": port,
        "status": "Skipped", # Default if port closed
        "vulnerable": False,
        "description": "Port closed"
    }

    # Strict-Transport-Security is not checked: this test talks plain HTTP, and
    # browsers ignore HSTS sent over plain HTTP, so its absence here means nothing.
    important_headers = [
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Content-Security-Policy"
    ]
    
    missing_headers = []

    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        code = s.connect_ex((target, port))
        
        if code == 0:
            request = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            s.sendall(request.encode())
            
            response = read_http_head(s)

            # Without a real HTTP response every header would look "missing"
            if not response.startswith("HTTP/"):
                result["description"] = "No plain HTTP response; headers not checked."
                return result

            result["status"] = "Checked"
            
            headers_found = []
            for line in response.split('\r\n')[1:]:
                if ':' in line:
                    key = line.split(':')[0].strip()
                    headers_found.append(key.lower())
            
            for header in important_headers:
                if header.lower() not in headers_found:
                    missing_headers.append(header)
            
            if missing_headers:
                result["vulnerable"] = True
                result["description"] = f"Missing security headers: {', '.join(missing_headers)}"
            else:
                result["description"] = "All checked security headers are present."

    except Exception as e:
        result["error"] = str(e)
    finally:
        if s:
            s.close()

    return result
