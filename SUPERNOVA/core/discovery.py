import math
import subprocess  # nosec B404 - fixed argv list, no shell, target is a validated IP
import platform
import concurrent.futures

def build_ping_command(ip_address, timeout_sec, current_os=None):
    """
    Builds the ping argv for the current OS. Each OS reads the wait time differently:
    Windows -w is whole milliseconds, macOS/BSD -W is milliseconds, Linux -W is
    whole seconds. Passing '1000.0' or '0.5' where an integer is expected makes
    ping fail and every host look DOWN.
    """
    current_os = (current_os or platform.system()).lower()
    timeout_ms = max(1, int(round(timeout_sec * 1000)))
    timeout_s = max(1, int(math.ceil(timeout_sec)))

    if current_os == 'windows':
        # Windows uses '-n' for packet count and '-w' for timeout in milliseconds
        return ['ping', '-n', '1', '-w', str(timeout_ms), ip_address]
    if current_os in ('darwin', 'freebsd', 'openbsd', 'netbsd'):
        # macOS/BSD use '-W' for the wait time in milliseconds
        return ['ping', '-n', '-c', '1', '-W', str(timeout_ms), ip_address]
    # Linux uses '-c' for packet count and '-W' for timeout in whole seconds
    return ['ping', '-n', '-c', '1', '-W', str(timeout_s), ip_address]

def is_host_up(ip_address, timeout_sec=2):
    """
    Performs an ICMP Ping to check if the target host is alive (Up).
    Includes cross-platform support to work on both Windows and Linux/macOS.
    ip_address must already be a validated IP string (main.py does this), and the
    command is passed as a list without a shell, so it cannot inject commands.
    """
    ping_cmd = build_ping_command(ip_address, timeout_sec)

    try:
        # Execute the ping command silently (hiding the standard output and errors to keep the terminal clean).
        # The extra timeout stops a stuck ping from hanging the whole scan.
        result = subprocess.call(ping_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,  # nosec B603
                                 timeout=timeout_sec + 5)

        # A return code of 0 means the ping was successful and the host responded
        return result == 0

    except subprocess.TimeoutExpired:
        return False
    except OSError as e:
        # Handle unexpected system errors (e.g., the 'ping' utility is missing)
        print(f"[!] Error checking host {ip_address}: {e}")
        return False

def find_live_hosts(ip_list, timeout_sec=1.0, max_threads=64):
    """
    Pings many hosts in parallel and returns the set of hosts that answered.
    Pinging a /24 one host at a time takes minutes when most addresses are empty.
    """
    live = set()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_threads)
    try:
        futures = {executor.submit(is_host_up, ip, timeout_sec): ip for ip in ip_list}
        for future in concurrent.futures.as_completed(futures):
            if future.result():
                live.add(futures[future])
    except BaseException:
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    executor.shutdown(wait=True)
    return live
