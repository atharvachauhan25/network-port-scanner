import argparse
import asyncio
import socket
import json
import csv
import ssl
from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.panel import Panel
from rich.layout import Layout
from typing import List, Tuple

# Top 100 ports according to Internet Assigned Numbers Authority (IANA)
TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5190, 5357, 5432,
    5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100,
    9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157
]

# Common port and their service mappings
PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    111: "RPCBind", 135: "MSRPC", 139: "netbios-ssn", 143: "IMAP", 443: "HTTPS", 445: "microsoft-ds",
    465: "SMTPS", 587: "SMTP (Submission)", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1900: "UPnP",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
}

async def grab_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int) -> str:
    """Attempts to grab a banner from a connected service."""
    banner = ""
    try:
        # Wait-only protocols (Server speaks first)
        if port in [21, 22, 25, 110, 143, 3306]:
            pass
        # HTTP/Web and UPnP protocols
        elif port in [80, 443, 1900, 8080, 8443]:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
        # DNS
        elif port == 53:
            # Simple DNS query for version.bind. TXT CH
            dns_query = b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03'
            writer.write(dns_query)
            await writer.drain()
        else:
            # Generic probe for unknown ports
            writer.write(b"\r\n\r\n")
            await writer.drain()
            
        # Try to read data with a short timeout
        data = await asyncio.wait_for(reader.read(1024), timeout=1.5)
        if data:
            banner = data.decode("utf-8", errors="replace").strip()
            # Clean up the banner (take just the first line for display)
            banner = banner.split("\n")[0][:50]
    except (asyncio.TimeoutError, ConnectionResetError, UnicodeDecodeError, Exception):
        pass
    return banner

async def scan_tcp_port(ip: str, port: int, timeout: float = 1.0) -> Tuple[int, str, str, str]:
    """Scans a single TCP port and returns (port, state, service, banner)."""
    service = PORT_SERVICES.get(port, "Unknown")
    state = "CLOSED"
    banner = ""
    
    try:
        if port in [443, 465, 993, 995, 8443]:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            coro = asyncio.open_connection(ip, port, ssl=ssl_context)
        else:
            coro = asyncio.open_connection(ip, port)
            
        reader, writer = await asyncio.wait_for(coro, timeout=timeout)
        state = "OPEN"
        
        banner = await grab_banner(reader, writer, port)
        
        writer.close()
        await writer.wait_closed()
    except asyncio.TimeoutError:
        state = "FILTERED"
    except (ConnectionRefusedError, OSError, ssl.SSLError):
        pass
        
    return (port, state, service, banner)

async def scan_udp_port(ip: str, port: int, timeout: float = 1.0) -> Tuple[int, str, str, str]:
    """Scans a single UDP port. Note: Works best on Windows for unprivileged scanning."""
    service = PORT_SERVICES.get(port, "Unknown")
    state = "OPEN|FILTERED"
    banner = ""
    
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    
    try:
        # Send a generic payload
        payload = b'\x00' * 32
        if port == 53:
            payload = b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03'
        elif port == 161: # SNMP
            payload = b'\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x13\x3d\xd3\x80\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00'
            
        await loop.sock_sendto(sock, payload, (ip, port))
        
        # Try to read response
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 1024), timeout=timeout)
        state = "OPEN"
        banner = "UDP Response Received"
    except asyncio.TimeoutError:
        # Timeout means we didn't get an ICMP Unreachable, so it might be open or dropped by firewall
        pass
    except ConnectionResetError:
        # On Windows, this means we received an ICMP Port Unreachable
        state = "CLOSED"
    except OSError:
        pass
    finally:
        sock.close()
        
    return (port, state, service, banner)

async def worker(queue: asyncio.Queue, results: List[Tuple[int, str, str, str]], ip: str, timeout: float, udp: bool):
    """Worker task to process ports from the queue."""
    while True:
        port = await queue.get()
        if port is None:
            break
        
        if udp:
            result = await scan_udp_port(ip, port, timeout)
        else:
            result = await scan_tcp_port(ip, port, timeout)
            
        if result[1] in ["OPEN", "OPEN|FILTERED"]: # Add open or open|filtered ports
            results.append(result)
        queue.task_done()

def generate_table(target: str, results: List[Tuple[int, str, str, str]], status: str, udp: bool) -> Table:
    """Generates a rich table with the current scan results."""
    proto = "UDP" if udp else "TCP"
    table = Table(title=f"[bold blue]Network {proto} Port Scan: {target}[/bold blue]", show_header=True, header_style="bold magenta")
    table.add_column("Port", style="dim", width=8, justify="right")
    table.add_column("State", width=15, justify="center")
    table.add_column("Service", width=15)
    table.add_column("Banner / Version Info", style="italic")
    
    # Sort results by port
    sorted_results = sorted(results, key=lambda x: x[0])
    
    for port, state, service, banner in sorted_results:
        if state == "OPEN":
            state_str = "[bold green]OPEN[/bold green]"
        elif state == "OPEN|FILTERED":
            state_str = "[bold yellow]OPEN|FILTERED[/bold yellow]"
        else:
            state_str = f"[dim]{state}[/dim]"
        table.add_row(str(port), state_str, service, banner)
        
    if not results:
        if status == "Scanning...":
            table.add_row("---", "---", "Scanning...", "Waiting for responses...")
        else:
            table.add_row("---", "---", "No open ports found", "---")
            
    return table

async def scan(ip: str, ports: List[int], concurrency: int = 100, timeout: float = 1.0, udp: bool = False) -> List[Tuple[int, str, str, str]]:
    """Main scanning logic with live rich UI updates."""
    console = Console()
    results: List[Tuple[int, str, str, str]] = []
    
    queue: asyncio.Queue = asyncio.Queue()
    for port in ports:
        queue.put_nowait(port)
        
    workers = []
    for _ in range(min(concurrency, len(ports))):
        workers.append(asyncio.create_task(worker(queue, results, ip, timeout, udp)))
        
    status = "Scanning..."
    
    with Live(Panel(generate_table(ip, results, status, udp)), console=console, refresh_per_second=4) as live:
        # Wait for all tasks in queue to be processed, updating UI while waiting
        while not queue.empty():
            await asyncio.sleep(0.25)
            live.update(Panel(generate_table(ip, results, status, udp)))
            
        await queue.join()
        
        # Stop workers
        for _ in workers:
            queue.put_nowait(None)
        await asyncio.gather(*workers)
        
        status = "Completed"
        live.update(Panel(generate_table(ip, results, status, udp)))
        
    console.print(f"[bold green]\nScan complete! Found {len(results)} active ports.[/bold green]")
    return sorted(results, key=lambda x: x[0])

def parse_ports(port_args: str) -> List[int]:
    """Parses port string (e.g. '80', '1-100', '80,443', '-p-') into a list of ints."""
    if not port_args:
        return TOP_100_PORTS
        
    if port_args == "-":
        return list(range(1, 65536))
        
    ports = set()
    for part in port_args.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(list(ports))

def export_json(filename: str, results: List[Tuple[int, str, str, str]]):
    data = [{"port": p, "state": st, "service": sv, "banner": b} for p, st, sv, b in results]
    with open(filename, 'w') as f:
        json.dump(data, f, indent=4)
    print(f"[+] Exported results to {filename}")

def export_csv(filename: str, results: List[Tuple[int, str, str, str]]):
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["Port", "State", "Service", "Banner"])
        for row in results:
            writer.writerow(row)
    print(f"[+] Exported results to {filename}")

def main():
    parser = argparse.ArgumentParser(description="Lightweight Network Port Scanner")
    parser.add_argument("target", help="Target IP address or hostname to scan")
    parser.add_argument("-p", "--ports", help="Ports to scan (e.g., '80', '1-100', '-'). Defaults to top 100.", default="")
    parser.add_argument("-t", "--timeout", help="Timeout for connections in seconds", type=float, default=1.0)
    parser.add_argument("-c", "--concurrency", help="Number of concurrent connections", type=int, default=100)
    parser.add_argument("-u", "--udp", help="Perform UDP scanning instead of TCP", action="store_true")
    parser.add_argument("-oJ", "--output-json", help="Export results to JSON file", dest="out_json")
    parser.add_argument("-oC", "--output-csv", help="Export results to CSV file", dest="out_csv")
    
    args = parser.parse_args()
    
    # Resolve hostname
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[ERROR] Could not resolve hostname: {args.target}")
        return
        
    ports_to_scan = parse_ports(args.ports)
    
    try:
        results = asyncio.run(scan(ip, ports_to_scan, args.concurrency, args.timeout, args.udp))
        
        if args.out_json:
            export_json(args.out_json, results)
        if args.out_csv:
            export_csv(args.out_csv, results)
            
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")

if __name__ == "__main__":
    main()
