import socket
import threading
from datetime import datetime

# List to store open ports (shared between all threads)
open_ports = []
lock = threading.Lock()

# Well-known port numbers and their service names
COMMON_SERVICES = {
    # Remote & File Sharing
    21: "FTP", 22: "SSH", 23: "Telnet",
    135: "RPC", 139: "NetBIOS", 445: "SMB",
    3389: "RDP",

    # Email
    25: "SMTP", 110: "POP3", 143: "IMAP",
    465: "SMTPS", 587: "SMTP-Submit", 993: "IMAPS", 995: "POP3S",

    # Web
    80: "HTTP", 443: "HTTPS",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Dev",

    # DNS & Network
    53: "DNS", 67: "DHCP", 68: "DHCP-Client",
    123: "NTP", 161: "SNMP", 162: "SNMP-Trap",

    # Databases
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
    5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    5984: "CouchDB", 9200: "Elasticsearch",

    # Messaging & Streaming
    5672: "RabbitMQ", 9092: "Kafka", 2181: "Zookeeper",

    # Containers & DevOps
    2375: "Docker", 2376: "Docker-TLS", 6443: "Kubernetes",
    10250: "Kubelet",

    # VPN & Proxy
    1194: "OpenVPN", 1723: "PPTP", 4500: "IPSec",
    8118: "Privoxy", 9050: "Tor",

    # Other Common
    111: "RPC-Bind", 512: "rexec", 513: "rlogin",
    514: "Syslog", 873: "Rsync", 2049: "NFS",
    5900: "VNC", 6000: "X11",
}

def get_service(port):
    """Return the service name for a port, or 'Unknown' if not in the list"""
    return COMMON_SERVICES.get(port, "Unknown")

def scan_port(target_ip, port):
    """Try to connect to a port — if it connects, the port is open"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        result = s.connect_ex((target_ip, port))
        s.close()

        if result == 0:
            service = get_service(port)
            with lock:
                open_ports.append((port, service))
                print(f"  [+] Port {port:<6} OPEN  →  {service}")
    except Exception:
        pass

def scan(target, start_port, end_port, max_threads=100):
    global open_ports
    open_ports = []

    # Convert domain name to IP address
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("[-] Error: Invalid IP or domain")
        return

    # Print scan info before starting
    print("=" * 50)
    print(f"  Port Scanner")
    print("=" * 50)
    print(f"  Target   : {target} ({target_ip})")
    print(f"  Ports    : {start_port} → {end_port}")
    print(f"  Threads  : {max_threads}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)
    print()

    threads = []

    for port in range(start_port, end_port + 1):
        t = threading.Thread(target=scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()

        # If we hit the thread limit, wait for all to finish before starting more
        if len(threads) >= max_threads:
            for t in threads:
                t.join()
            threads = []

    # Wait for any remaining threads to finish
    for t in threads:
        t.join()

    # Print the final results
    print()
    print("=" * 50)
    print(f"  Scan Complete — {datetime.now().strftime('%H:%M:%S')}")
    print("=" * 50)

    if open_ports:
        open_ports.sort()
        print(f"\n  Open Ports ({len(open_ports)} found):\n")
        for port, service in open_ports:
            print(f"    {port:<6} →  {service}")
    else:
        print("\n  No open ports found.")

    print()


if __name__ == "__main__":
    print("\n  Simple Port Scanner")
    print("  -------------------\n")

    target = input("  Target (IP or domain): ").strip()
    while not target:
        print("  [-] Please enter a target.")
        target = input("  Target (IP or domain): ").strip()

    while True:
        try:
            start_port = int(input("  Start port: ").strip())
            if 1 <= start_port <= 65535:
                break
            print("  [-] Port must be between 1 and 65535.")
        except ValueError:
            print("  [-] Please enter a valid number.")

    while True:
        try:
            end_port = int(input("  End port: ").strip())
            if start_port <= end_port <= 65535:
                break
            print(f"  [-] End port must be between {start_port} and 65535.")
        except ValueError:
            print("  [-] Please enter a valid number.")

    scan(target, start_port, end_port)