import nmap
import socket
import json
import time
from datetime import datetime
from prettytable import PrettyTable
from colorama import Fore, Style, init

init(autoreset=True)

class SentinelEnterpriseAuditor:
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.results = {}

    def get_local_network(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('8.8.8.8', 80))
            ip = s.getsockname()[0]
            return ".".join(ip.split('.')[:-1]) + ".0/24"
        except:
            return "192.168.1.0/24"
        finally:
            s.close()

    def scan_network(self, ip_range):
        print(f"\n{Fore.BLUE}[*] Discovering active assets in: {Fore.WHITE}{ip_range}...")
        self.nm.scan(hosts=ip_range, arguments='-sn -PR')
        
        table = PrettyTable([f"{Fore.CYAN}IP Address", "MAC Address", "Vendor Status"])
        found_hosts = []
        
        for host in self.nm.all_hosts():
            mac = self.nm[host]['addresses'].get('mac', 'Unknown/Gateway')
            vendor = self.nm[host].get('vendor', {}).get(mac, 'Generic Device')
            table.add_row([host, mac, vendor])
            found_hosts.append(host)
            
        print(table)
        return found_hosts

    def deep_vulnerability_audit(self, target_ip):
        print(f"\n{Fore.RED}[!] Launching Deep Vulnerability Audit on: {Fore.WHITE}{target_ip}")
        print(f"{Fore.YELLOW}[*] Executing NSE Script Mapping and OS Fingerprinting (Please wait)...")
        
        # -O: OS detection, -sV: Service Version, --script vuln: Vulnerability scanning
        self.nm.scan(target_ip, arguments='-O -sV --script vuln -T4')
        
        if target_ip not in self.nm.all_hosts():
            print(f"{Fore.RED}[X] Target host went offline.")
            return

        # OS aniqlash
        os_match = "Unknown OS"
        if 'osmatch' in self.nm[target_ip] and self.nm[target_ip]['osmatch']:
            os_match = self.nm[target_ip]['osmatch'][0]['name']

        print(f"{Fore.GREEN}[√] Detected OS: {Fore.WHITE}{os_match}")
        
        audit_data = {"ip": target_ip, "os": os_match, "vulnerabilities": []}
        table = PrettyTable(["Port", "Service", "Version", "Vulnerability Details"])

        for proto in self.nm[target_ip].all_protocols():
            ports = self.nm[target_ip][proto].keys()
            for port in ports:
                service_info = self.nm[target_ip][proto][port]
                service = service_info['name']
                version = f"{service_info.get('product', '')} {service_info.get('version', '')}".strip()
                scripts = service_info.get('script', {})
                
                vuln_info = "No critical CVEs found"
                if scripts:
                    vuln_info = "\n".join([f"[{k}]" for k in scripts.keys()])

                table.add_row([port, service, version if version else "N/A", vuln_info])
                audit_data["vulnerabilities"].append({
                    "port": port, "service": service, "version": version, "vuln": vuln_info
                })

        print(table)
        self.generate_markdown_report(audit_data)

    def generate_markdown_report(self, data):
        filename = f"Vulnerability_Report_{data['ip']}.md"
        with open(filename, "w") as f:
            f.write(f"# Cybersecurity Assessment Report\n")
            f.write(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write(f"## 1. Target Infrastructure\n")
            f.write(f"* **Target IP:** {data['ip']}\n")
            f.write(f"* **Operating System:** {data['os']}\n\n")
            f.write(f"## 2. Identified Vulnerabilities & Open Ports\n")
            f.write(f"| Port | Service | Version | Findings / CVEs |\n")
            f.write(f"|------|---------|---------|-----------------|\n")
            for v in data['vulnerabilities']:
                f.write(f"| {v['port']} | {v['service']} | {v['version']} | {v['vuln']} |\n")
        print(f"\n{Fore.GREEN}[√] Professional Markdown Report Generated: {Fore.WHITE}{filename}")

    def run(self):
        print(f"{Fore.RED}==================================================")
        print(f"{Fore.WHITE}       SENTINEL ENTERPRISE AUDITOR v5.0           ")
        print(f"{Fore.RED}==================================================")
        
        default_net = self.get_local_network()
        hosts = self.scan_network(default_net)
        
        if not hosts:
            print(f"{Fore.RED}[!] No active hosts found.")
            return
            
        target = input(f"\n{Fore.YELLOW}Select Target IP for Deep Vulnerability Audit: ")
        if target in hosts:
            self.deep_vulnerability_audit(target)
        else:
            print(f"{Fore.RED}[X] Invalid IP address.")

if __name__ == "__main__":
    engine = SentinelEnterpriseAuditor()
    engine.run()
