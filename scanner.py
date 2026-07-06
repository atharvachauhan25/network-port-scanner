import argparse
import asyncio
import socket
import ssl
from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.panel import Panel
from typing import List, Tuple

TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5190, 5357, 5432,
    5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100,
    9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157
]

PORT_SERVICES = {
    21: "FTP", 1900: "UPnP", 8443: "HTTPS-Alt", 8080: "HTTP-Proxy", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    111: "RPCBind", 135: "MSRPC", 139: "netbios-ssn", 143: "IMAP", 443: "HTTPS", 445: "microsoft-ds",
    465: "SMTPS", 587: "SMTP (Submission)", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Proxy"
}

async def grab_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int) -> str:
    banner = ""
    try:
        if port in [21, 22, 25, 110, 143, 3306]:
            pass
        elif port in [80, 443, 1900, 8080, 8443]:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
        elif port == 53:
            writer.write(b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03')
            await writer.drain()
        else:
            writer.write(b"\r\n\r\n")
            await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), timeout=1.5)
        if data:
            banner = data.decode("utf-8", errors="replace").strip().split("\n")[0][:50]
    except Exception:
        pass
    return banner

async def scan_port(ip: str, port: int, timeout: float = 1.0) -> Tuple[int, bool, str, str]:
    service = PORT_SERVICES.get(port, "Unknown")
    is_open = False
    banner = ""
    try:
        if port in [443, 465, 993, 995, 8443]:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            coro = asyncio.open_connection(ip, port, ssl=ctx)
        else:
            coro = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(coro, timeout=timeout)
        is_open = True
        banner = await grab_banner(reader, writer, port)
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    return (port, is_open, service, banner)

async def worker(queue: asyncio.Queue, results: List, ip: str, timeout: float):
    while True:
        port = await queue.get()
        if port is None: break
        result = await scan_port(ip, port, timeout)
        if result[1]: results.append(result)
        queue.task_done()

def generate_table(target: str, results: List, status: str) -> Table:
    table = Table(title=f"[bold blue]Network Port Scan: {target}[/bold blue]", show_header=True, header_style="bold magenta")
    table.add_column("Port", justify="right")
    table.add_column("State", justify="center")
    table.add_column("Service")
    table.add_column("Banner / Version Info", style="italic")
    for port, is_open, service, banner in sorted(results, key=lambda x: x[0]):
        table.add_row(str(port), "[bold green]OPEN[/bold green]", service, banner)
    if not results:
        table.add_row("---", "---", status if status=="Scanning..." else "No open ports found", "---")
    return table

async def scan(ip: str, ports: List[int], concurrency: int, timeout: float):
    console = Console()
    results = []
    queue = asyncio.Queue()
    for p in ports: queue.put_nowait(p)
    workers = [asyncio.create_task(worker(queue, results, ip, timeout)) for _ in range(min(concurrency, len(ports)))]
    status = "Scanning..."
    with Live(Panel(generate_table(ip, results, status)), console=console, refresh_per_second=4) as live:
        while not queue.empty():
            await asyncio.sleep(0.25)
            live.update(Panel(generate_table(ip, results, status)))
        await queue.join()
        for _ in workers: queue.put_nowait(None)
        await asyncio.gather(*workers)
        status = "Completed"
        live.update(Panel(generate_table(ip, results, status)))
    console.print(f"[bold green]\nScan complete! Found {len(results)} open ports.[/bold green]")

def parse_ports(port_args: str) -> List[int]:
    if not port_args: return TOP_100_PORTS
    ports = set()
    for part in port_args.split(","):
        if "-" in part:
            s, e = part.split("-")
            ports.update(range(int(s), int(e) + 1))
        else:
            ports.add(int(part))
    return sorted(list(ports))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("-p", "--ports", default="")
    parser.add_argument("-t", "--timeout", type=float, default=1.0)
    parser.add_argument("-c", "--concurrency", type=int, default=100)
    args = parser.parse_args()
    try:
        ip = socket.gethostbyname(args.target)
        asyncio.run(scan(ip, parse_ports(args.ports), args.concurrency, args.timeout))
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
