import requests
import time
import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from collections import defaultdict
import threading
from datetime import datetime
import random
import os
import socket
import ssl
import urllib3
from urllib3.exceptions import InsecureRequestWarning

from utils import format_duration, extract_title_from_html, take_screenshot

urllib3.disable_warnings(InsecureRequestWarning)

class CymaIntelligence:
    def __init__(self, domain, threads=5, timeout=30, securitytrails_api_key=None, virustotal_api_key=None, subfinder_config=None, shodan_api_key=None):
        self.domain = domain
        self.threads = threads
        self.timeout = timeout
        self.securitytrails_api_key = securitytrails_api_key
        self.virustotal_api_key = virustotal_api_key
        self.subfinder_config = subfinder_config
        self.shodan_api_key = shodan_api_key
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:89.0) Gecko/20100101 Firefox/89.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:89.0) Gecko/20100101 Firefox/89.0",
            "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:89.0) Gecko/20100101 Firefox/89.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/91.0.864.59"
        ]
        self.results = defaultdict(set)
        self.lock = threading.Lock()
        self.source_timings = {}
        self.subdomain_status = {}

    def get_random_headers(self):
        return {
            "User-Agent": random.choice(self.user_agents),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Cache-Control": "max-age=0",
        }
        
    def is_valid_subdomain(self, subdomain):
        if not subdomain or subdomain.startswith('*'):
            return False
        subdomain = subdomain.replace('*.', '').strip().lower()
        domain_pattern = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$')
        if not domain_pattern.match(subdomain):
            return False
        target_domain = self.domain.lower()
        return subdomain.endswith(target_domain) or subdomain == target_domain

    def fetch_crtsh_subdomains(self):
        source = "crt.sh"
        url = f"https://crt.sh/?q=%.{self.domain}&output=json"
        start_time = time.time()
        for attempt in range(3):
            try:
                print(f"\033[94m[*] Fetching from {source}... (attempt {attempt+1})\033[0m")
                headers = self.get_random_headers()
                response = requests.get(url, headers=headers, timeout=self.timeout)
                if response.status_code != 200:
                    print(f"\033[91m[-] {source} returned status {response.status_code}\033[0m")
                    time.sleep(2)
                    continue
                data = response.json()
                subdomains = set()
                if isinstance(data, list):
                    for entry in data:
                        if isinstance(entry, dict):
                            name_value = entry.get("name_value", "")
                            if name_value:
                                for subdomain in name_value.split("\n"):
                                    subdomain = subdomain.strip()
                                    if self.is_valid_subdomain(subdomain):
                                        subdomains.add(subdomain)
                with self.lock:
                    self.results[source].update(subdomains)
                    self.source_timings[source] = time.time() - start_time
                duration = format_duration(time.time() - start_time)
                print(f"\033[92m[+] {source}: Found {len(subdomains)} subdomains in {duration}\033[0m")
                return subdomains
            except Exception as e:
                print(f"\033[91m[-] {source} error: {e}\033[0m")
                time.sleep(3)
        duration = format_duration(time.time() - start_time)
        print(f"\033[91m[-] {source} failed after 3 attempts ({duration})\033[0m")
        with self.lock:
            self.source_timings[source] = time.time() - start_time
        return set()
    
    def fetch_hackertarget_subdomains(self):
        source = "hackertarget"
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        start_time = time.time()
        try:
            print(f"\033[94m[*] Fetching from {source}...\033[0m")
            headers = self.get_random_headers()
            response = requests.get(url, headers=headers, timeout=self.timeout)
            subdomains = set()
            if response.status_code == 200:
                lines = response.text.strip().split('\n')
                for line in lines:
                    if ',' in line:
                        sub, _ = line.split(',', 1)
                        sub = sub.strip()
                        if self.is_valid_subdomain(sub):
                            subdomains.add(sub)
            with self.lock:
                self.results[source].update(subdomains)
                self.source_timings[source] = time.time() - start_time
            duration = format_duration(time.time() - start_time)
            print(f"\033[92m[+] {source}: Found {len(subdomains)} subdomains in {duration}\033[0m")
            return subdomains
        except Exception as e:
            print(f"\033[91m[-] {source} error: {e}\033[0m")
            time.sleep(3)
        duration = format_duration(time.time() - start_time)
        with self.lock:
            self.source_timings[source] = time.time() - start_time
        return set()

    def fetch_subfinder_subdomains(self):
        source = "subfinder"
        start_time = time.time()
        subdomains = set()
        try:
            print(f"\033[94m[*] Running subfinder for {self.domain} ...\033[0m")
            subfinder_exe = "subfinder.exe" if os.name == "nt" else "subfinder"
            subfinder_cmd = [
                subfinder_exe,
                "-d", self.domain,
                "-silent"
            ]
            if self.subfinder_config and os.path.exists(self.subfinder_config):
                subfinder_cmd.extend(["-pc", self.subfinder_config])
            result = subprocess.run(
                subfinder_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout * 2
            )
            stdout_lines = result.stdout.strip().splitlines()
            for line in stdout_lines:
                subdomain = line.strip()
                if self.is_valid_subdomain(subdomain):
                    subdomains.add(subdomain)
            with self.lock:
                self.results[source].update(subdomains)
                self.source_timings[source] = time.time() - start_time
            duration = format_duration(time.time() - start_time)
            print(f"\033[92m[+] {source}: Found {len(subdomains)} subdomains in {duration}\033[0m")
        except Exception as e:
            print(f"\033[91m[-] {source} error: {e}\033[0m")
        duration = format_duration(time.time() - start_time)
        with self.lock:
            self.source_timings[source] = time.time() - start_time
        return subdomains

    def fetch_shodan_subdomains(self):
        if not self.shodan_api_key:
            print("\033[91m[-] Shodan API key not provided, skipping...\033[0m")
            return set()
        source = "shodan"
        start_time = time.time()
        subdomains = set()
        try:
            print(f"\033[94m[*] Fetching from {source}...\033[0m")
            url = f"https://api.shodan.io/dns/domain/{self.domain}?key={self.shodan_api_key}"
            headers = self.get_random_headers()
            response = requests.get(url, headers=headers, timeout=self.timeout)
            if response.status_code == 200:
                data = response.json()
                if "subdomains" in data and isinstance(data["subdomains"], list):
                    for subdomain in data["subdomains"]:
                        if isinstance(subdomain, str):
                            full_subdomain = f"{subdomain}.{self.domain}"
                            if self.is_valid_subdomain(full_subdomain):
                                subdomains.add(full_subdomain)
                subdomains.add(self.domain)
            with self.lock:
                self.results[source].update(subdomains)
                self.source_timings[source] = time.time() - start_time
            duration = format_duration(time.time() - start_time)
            print(f"\033[92m[+] {source}: Found {len(subdomains)} subdomains in {duration}\033[0m")
            return subdomains
        except Exception as e:
            print(f"\033[91m[-] {source} error: {e}\033[0m")
        duration = format_duration(time.time() - start_time)
        with self.lock:
            self.source_timings[source] = time.time() - start_time
        return set()

    def fetch_securitytrails_subdomains(self):
        if not self.securitytrails_api_key:
            print("\033[91m[-] SecurityTrails API key not provided, skipping...\033[0m")
            return set()
        source = "securitytrails"
        url = f"https://api.securitytrails.com/v1/domain/{self.domain}/subdomains"
        start_time = time.time()
        headers = self.get_random_headers()
        headers["APIKEY"] = self.securitytrails_api_key
        try:
            print(f"\033[94m[*] Fetching from {source}...\033[0m")
            response = requests.get(url, headers=headers, timeout=self.timeout)
            subdomains = set()
            if response.status_code == 200:
                data = response.json()
                if 'subdomains' in data:
                    subdomain_list = data['subdomains']
                    if isinstance(subdomain_list, list):
                        for subdomain in subdomain_list:
                            if subdomain and isinstance(subdomain, str):
                                full_subdomain = f"{subdomain}.{self.domain}"
                                if self.is_valid_subdomain(full_subdomain):
                                    subdomains.add(full_subdomain)
                subdomains.add(self.domain)
            with self.lock:
                self.results[source].update(subdomains)
                self.source_timings[source] = time.time() - start_time
            duration = format_duration(time.time() - start_time)
            print(f"\033[92m[+] {source}: Found {len(subdomains)} subdomains in {duration}\033[0m")
            return subdomains
        except Exception as e:
            print(f"\033[91m[-] {source} error: {e}\033[0m")
        duration = format_duration(time.time() - start_time)
        with self.lock:
            self.source_timings[source] = time.time() - start_time
        return set()

    def fetch_virustotal_subdomains(self):
        if not self.virustotal_api_key:
            print("\033[91m[-] VirusTotal API key not provided, skipping...\033[0m")
            return set()
        source = "virustotal"
        url = f"https://www.virustotal.com/vtapi/v2/domain/report"
        start_time = time.time()
        params = {
            'apikey': self.virustotal_api_key,
            'domain': self.domain
        }
        try:
            print(f"\033[94m[*] Fetching from {source}...\033[0m")
            headers = self.get_random_headers()
            response = requests.get(url, params=params, headers=headers, timeout=self.timeout)
            subdomains = set()
            if response.status_code == 200:
                data = response.json()
                if 'subdomains' in data:
                    subdomain_list = data['subdomains']
                    if isinstance(subdomain_list, list):
                        for subdomain in subdomain_list:
                            if isinstance(subdomain, str) and self.is_valid_subdomain(subdomain):
                                subdomains.add(subdomain)
                if 'detected_urls' in data:
                    detected_urls = data['detected_urls']
                    if isinstance(detected_urls, list):
                        for url_info in detected_urls[:100]:
                            if isinstance(url_info, dict):
                                url = url_info.get('url', '')
                                try:
                                    parsed_url = urlparse(url)
                                    if parsed_url.netloc:
                                        hostname = parsed_url.netloc.lower().split(':')[0]
                                        if self.is_valid_subdomain(hostname):
                                            subdomains.add(hostname)
                                except:
                                    continue
                if 'undetected_urls' in data:
                    undetected_urls = data['undetected_urls']
                    if isinstance(undetected_urls, list):
                        for url_info in undetected_urls[:100]:
                            if isinstance(url_info, dict):
                                url = url_info.get('url', '')
                                try:
                                    parsed_url = urlparse(url)
                                    if parsed_url.netloc:
                                        hostname = parsed_url.netloc.lower().split(':')[0]
                                        if self.is_valid_subdomain(hostname):
                                            subdomains.add(hostname)
                                except:
                                    continue
                subdomains.add(self.domain)
            with self.lock:
                self.results[source].update(subdomains)
                self.source_timings[source] = time.time() - start_time
            duration = format_duration(time.time() - start_time)
            print(f"\033[92m[+] {source}: Found {len(subdomains)} subdomains in {duration}\033[0m")
            return subdomains
        except Exception as e:
            print(f"\033[91m[-] {source} error: {e}\033[0m")
        duration = format_duration(time.time() - start_time)
        with self.lock:
            self.source_timings[source] = time.time() - start_time
        return set()

    def check_subdomain_status(self, subdomain):
        status = {
            "dns_resolves": False,
            "active": False, 
            "http": False, 
            "https": False,
            "http_status": None,
            "https_status": None,
            "http_title": "",
            "https_title": "",
            "redirect_url": "",
            "technologies": [],
            "screenshots": {}
        }
        screenshots_dir = "screenshots"
        os.makedirs(screenshots_dir, exist_ok=True)
        try:
            ip_address = socket.gethostbyname(subdomain)
            status["dns_resolves"] = True
            status["ip_address"] = ip_address
        except Exception:
            status["dns_resolves"] = False
            return status
        try:
            http_url = f"http://{subdomain}"
            response = requests.get(
                http_url, 
                headers=self.get_random_headers(), 
                timeout=8, 
                allow_redirects=True,
                verify=False
            )
            if response.status_code:
                status["http"] = True
                status["http_status"] = response.status_code
                status["active"] = True
                if response.url != http_url:
                    status["redirect_url"] = response.url
                if 'text/html' in response.headers.get('content-type', '').lower():
                    status["http_title"] = extract_title_from_html(response.text)
                response_text = response.text.lower()
                inactive_indicators = [
                    'domain for sale', 'parked domain', 'coming soon', 
                    'under construction', 'default page', 'apache2 ubuntu default page',
                    'nginx default page', 'this domain is for sale', 'godaddy',
                    'domain parking', 'sedo domain parking'
                ]
                if any(indicator in response_text for indicator in inactive_indicators):
                    status["http_title"] += " [PARKED/INACTIVE]"
                screenshot_path = os.path.join(screenshots_dir, f"{subdomain}_http.png")
                if take_screenshot(http_url, screenshot_path):
                    status["screenshots"]["http"] = screenshot_path
        except Exception:
            status["http"] = False
        try:
            https_url = f"https://{subdomain}"
            response = requests.get(
                https_url, 
                headers=self.get_random_headers(), 
                timeout=8, 
                allow_redirects=True,
                verify=False
            )
            if response.status_code:
                status["https"] = True
                status["https_status"] = response.status_code
                status["active"] = True
                if response.url != https_url and not status["redirect_url"]:
                    status["redirect_url"] = response.url
                if 'text/html' in response.headers.get('content-type', '').lower():
                    status["https_title"] = extract_title_from_html(response.text)
                response_text = response.text.lower()
                inactive_indicators = [
                    'domain for sale', 'parked domain', 'coming soon', 
                    'under construction', 'default page', 'apache2 ubuntu default page',
                    'nginx default page', 'this domain is for sale', 'godaddy',
                    'domain parking', 'sedo domain parking'
                ]
                if any(indicator in response_text for indicator in inactive_indicators):
                    status["https_title"] += " [PARKED/INACTIVE]"
                screenshot_path = os.path.join(screenshots_dir, f"{subdomain}_https.png")
                if take_screenshot(https_url, screenshot_path):
                    status["screenshots"]["https"] = screenshot_path
        except Exception:
            status["https"] = False
        if status["dns_resolves"] and (status["http"] or status["https"]):
            http_parked = "PARKED/INACTIVE" in status.get("http_title", "")
            https_parked = "PARKED/INACTIVE" in status.get("https_title", "")
            if status["http"] and status["https"]:
                if http_parked and https_parked:
                    status["active"] = "parked"
                else:
                    status["active"] = True
            elif status["http"] and http_parked:
                status["active"] = "parked"
            elif status["https"] and https_parked:
                status["active"] = "parked"
            else:
                status["active"] = True
        else:
            status["active"] = False
        return status

    def aggregate_results(self):
        all_subdomains = set()
        source_mapping = {}
        for source, subdomains in self.results.items():
            for subdomain in subdomains:
                all_subdomains.add(subdomain)
                if subdomain not in source_mapping:
                    source_mapping[subdomain] = []
                source_mapping[subdomain].append(source)
        return sorted(all_subdomains), source_mapping

    def enrich_subdomains(self, subdomains):
        print(f"\033[94m[*] Checking detailed status (DNS/HTTP/HTTPS/Content/Screenshot) for {len(subdomains)} subdomains...\033[0m")
        print(f"\033[93m[*] This may take a while as we perform comprehensive checks...\033[0m")
        with ThreadPoolExecutor(max_workers=min(15, self.threads * 2)) as executor:
            future_to_subdomain = {executor.submit(self.check_subdomain_status, subdomain): subdomain for subdomain in subdomains}
            completed = 0
            for future in as_completed(future_to_subdomain):
                subdomain = future_to_subdomain[future]
                completed += 1
                try:
                    status = future.result()
                    self.subdomain_status[subdomain] = status
                except Exception as e:
                    self.subdomain_status[subdomain] = {
                        "dns_resolves": False, "active": False, "http": False, 
                        "https": False, "http_status": None, "https_status": None,
                        "http_title": "", "https_title": "", "redirect_url": "", "screenshots": {}
                    }
                if completed % 10 == 0:
                    print(f"\033[96m[*] Checked {completed}/{len(subdomains)} subdomains...\033[0m")
        print("\033[92m[*] Enhanced status check complete.\033[0m")

    def run_enumeration(self):
        start_time = time.time()
        start_datetime = datetime.now()
        print(f"\033[96m[*] Starting Cyma Intelligence enumeration for: {self.domain}\033[0m")
        print(f"\033[96m[*] Start time: {start_datetime.strftime('%Y-%m-%d %H:%M:%S')}\033[0m")
        print(f"\033[96m[*] Using {self.threads} threads with {self.timeout}s timeout\033[0m")
        print("\033[95m" + "=" * 80 + "\033[0m")
        functions = [
            self.fetch_crtsh_subdomains,
            self.fetch_hackertarget_subdomains,
            self.fetch_subfinder_subdomains,
            self.fetch_shodan_subdomains
        ]
        if self.virustotal_api_key:
            functions.append(self.fetch_virustotal_subdomains)
        if self.securitytrails_api_key:
            functions.append(self.fetch_securitytrails_subdomains)
        max_workers = min(self.threads, len(functions))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(func) for func in functions]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    print(f"\033[91m[-] Thread error: {e}\033[0m")
        unique_subdomains, source_mapping = self.aggregate_results()
        self.enrich_subdomains(unique_subdomains)
        end_time = time.time()
        end_datetime = datetime.now()
        total_duration = end_time - start_time
        print("\033[95m" + "=" * 80 + "\033[0m")
        print(f"\033[92m[*] Cyma Intelligence enumeration completed!\033[0m")
        print(f"\033[96m[*] End time: {end_datetime.strftime('%Y-%m-%d %H:%M:%S')}\033[0m")
        print(f"\033[96m[*] Total duration: {format_duration(total_duration)}\033[0m")
        print(f"\033[92m[+] Number of unique subdomains found: {len(unique_subdomains)}\033[0m")
        return unique_subdomains, source_mapping

    def display_timing_summary(self):
        if self.source_timings:
            print(f"\n\033[96m[*] Cyma Intelligence Source Timing Summary:\033[0m")
            for source, duration in self.source_timings.items():
                formatted_duration = format_duration(duration)
                subdomain_count = len(self.results.get(source, set()))
                rate = subdomain_count / duration if duration > 0 else 0
                print(f"  \033[94m{source:15}\033[0m: {formatted_duration:>10} ({subdomain_count} subdomains, {rate:.1f}/sec)")

    def display_summary_statistics(self, subdomains):
        total = len(subdomains)
        dns_resolving = sum(1 for s in subdomains if self.subdomain_status.get(s, {}).get("dns_resolves", False))
        http_working = sum(1 for s in subdomains if self.subdomain_status.get(s, {}).get("http", False))
        https_working = sum(1 for s in subdomains if self.subdomain_status.get(s, {}).get("https", False))
        active = sum(1 for s in subdomains if self.subdomain_status.get(s, {}).get("active") == True)
        parked = sum(1 for s in subdomains if self.subdomain_status.get(s, {}).get("active") == "parked")
        print(f"\n\033[95m[*] Cyma Intelligence Summary Statistics:\033[0m")
        print(f"  \033[96mTotal Subdomains Found:\033[0m {total}")
        print(f"  \033[92mDNS Resolving:\033[0m {dns_resolving} ({dns_resolving/total*100:.1f}%)")
        print(f"  \033[92mHTTP Accessible:\033[0m {http_working} ({http_working/total*100:.1f}%)")
        print(f"  \033[92mHTTPS Accessible:\033[0m {https_working} ({https_working/total*100:.1f}%)")
        print(f"  \033[92mActively Hosted:\033[0m {active} ({active/total*100:.1f}%)")
        print(f"  \033[93mParked/Inactive:\033[0m {parked} ({parked/total*100:.1f}%)")