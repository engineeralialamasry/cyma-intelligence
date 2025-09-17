# Cyma Intelligence

**Author:** Ali Al Masry  
**Sources:** crt.sh | HackerTarget | Subfinder | Shodan | VirusTotal | SecurityTrails  
**Features:** DNS Resolution | HTTP/HTTPS Detection | Multi-threaded Processing | Enhanced Status Checking

---

## Overview

**Cyma Intelligence** is a powerful Python-based subdomain enumeration and status checker for any target domain.  
It fetches subdomains from multiple sources, performs thorough DNS and HTTP/HTTPS checks, and generates detailed multi-format reports, including screenshots and a rich HTML dashboard.

---

## Features

- **Multi-source Subdomain Discovery:**  
  Integrates crt.sh, HackerTarget, Subfinder, Shodan, VirusTotal, and SecurityTrails.
- **DNS Resolution & Status Checking:**  
  Checks for DNS, HTTP, HTTPS, active hosting, redirect URLs, and page titles.
- **Multi-threaded Processing:**  
  Fast and efficient, with customizable thread and timeout settings.
- **Automated Screenshots:**  
  Captures screenshots of live web pages for visual reporting.
- **Comprehensive Reporting:**  
  Generates TXT, JSON, CSV, and HTML reports.

---

## Usage

### 1. **Install Requirements**

```bash
pip install selenium requests
```
Download [ChromeDriver](https://chromedriver.chromium.org/downloads) and place it in your project folder.

---

### 2. **Run the Tool**

```bash
python main.py
```
By default, the tool will start the enumeration for your target domain (e.g. `mycyma.com`).

---

### 3. **Output Files**

After running, you will get:
- `results.txt` — Plain text summary
- `results.json` — Structured results
- `results.csv` — Tabular data
- `results.html` — Interactive HTML report (with screenshots)
- `screenshots/` — Folder containing captured screenshots

---

## Example Output

```
[*] Starting Cyma Intelligence enumeration for: mycyma.com
[*] Using 5 threads with 30s timeout
[*] Fetching from crt.sh...
[*] Fetching from hackertarget...
...
[+] Number of unique subdomains found: 5
[+] TXT results written to results.txt
[+] JSON results written to results.json
[+] CSV results written to results.csv
[+] HTML report written to results.html
```

---

## Customization

- **Adjust thread count and timeout** in `main.py` for performance tuning.
- **Add or remove data sources** in `cyma_intel.py`.
- **Change screenshot size** by editing CSS in your HTML report generator.
- **Modify report templates** for your organization's branding.

---

## Sources Used

- **crt.sh**
- **HackerTarget**
- **Subfinder**
- **Shodan**
- **VirusTotal**
- **SecurityTrails**

---


## Credits

- Developed by Ali Al Masry
