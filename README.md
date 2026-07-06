# Network Port Scanner

A lightweight, high-speed Python-based asynchronous TCP/UDP port scanner engineered for rapid network diagnostics and reconnaissance. Designed as a streamlined alternative to heavyweights like Nmap, this tool delivers fast port state verification, smart banner grabbing, and structured data exports.

## Features
- **Concurrent TCP & UDP Scanning**: Leverages Python's `asyncio` for blazing fast scans.
- **Smart Banner Grabbing**: Intelligently adapts payloads (HTTP, DNS, wait-only) based on target ports.
- **SSL Support**: Automatically wraps known secure ports (e.g., 443, 8443) in a TLS context to grab banners through encrypted tunnels.
- **Service Identification**: Built-in dictionary maps open ports to common services.
- **Rich Terminal UI**: Live-updating, clean dropdown-style tables using the `rich` library.
- **Data Export**: Export your results easily to JSON (`-oJ`) or CSV (`-oC`).

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/network-port-scanner.git
   cd network-port-scanner
   ```

2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

Run the scanner with a target IP or hostname:

```bash
# Scan a specific target (defaults to top 100 ports)
python scanner.py scanme.nmap.org

# Scan all 65,535 ports
python scanner.py 192.168.1.1 -p -

# Scan specific UDP ports
python scanner.py 192.168.1.1 -p 53,161 -u

# Export results to JSON and CSV
python scanner.py 10.0.0.5 -p 22,80,443 -oJ results.json -oC results.csv
```
