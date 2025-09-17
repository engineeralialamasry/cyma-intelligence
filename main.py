import argparse
from cyma_intel import CymaIntelligence
from utils import format_duration, save_html_report
from banner import print_banner
import json
import csv

def main():
    print_banner()
    parser = argparse.ArgumentParser(description="Cyma Intelligence Subdomain Enumeration Tool")
    parser.add_argument("domain", help="Target domain for enumeration (e.g., example.com)")
    parser.add_argument("-t", "--threads", type=int, default=5, help="Number of threads to use (default: 5)")
    parser.add_argument("--timeout", type=int, default=30, help="Timeout for requests in seconds (default: 30)")
    parser.add_argument("-o", "--output", type=str, default="results", help="Output file base name (default: results)")

    # Default API keys set here for convenience
    parser.add_argument("--st-api-key", type=str, default="JtjgM0vcj_b93t5pRixzERfCDGGYe1Oy", help="SecurityTrails API key")
    parser.add_argument("--vt-api-key", type=str, default="54b62a1abbc5a48f39f14b23de246484862275b1135dc0f53710369287b27544", help="VirusTotal API key")
    parser.add_argument("--shodan-api-key", type=str, default="IH6nMVwmTl3CJoPn3zE5LCTuiXteNzSl", help="Shodan API key")

    parser.add_argument("--subfinder-config", type=str, help="Path to subfinder config file")
    args = parser.parse_args()

    cyma = CymaIntelligence(
        domain=args.domain,
        threads=args.threads,
        timeout=args.timeout,
        securitytrails_api_key=args.st_api_key,
        virustotal_api_key=args.vt_api_key,
        subfinder_config=args.subfinder_config,
        shodan_api_key=args.shodan_api_key
    )

    subdomains, source_mapping = cyma.run_enumeration()

    cyma.display_timing_summary()
    cyma.display_summary_statistics(subdomains)

    output_base = args.output

    # TXT results
    txt_file = f"{output_base}.txt"
    with open(txt_file, "w", encoding="utf-8") as f:
        for sub in subdomains:
            sources = ",".join(source_mapping.get(sub, []))
            status = cyma.subdomain_status.get(sub, {})
            screenshots = status.get('screenshots', {})
            line = (
                f"{sub}\t{sources}\tDNS:{status.get('dns_resolves')}\t"
                f"HTTP:{status.get('http')}\tHTTPS:{status.get('https')}\t"
                f"Active:{status.get('active')}\tScreenshots:{screenshots}\n"
            )
            f.write(line)
    print(f"\033[92m[+] TXT results written to {txt_file}\033[0m")

    # JSON results
    json_file = f"{output_base}.json"
    results = []
    for sub in subdomains:
        results.append({
            "subdomain": sub,
            "sources": source_mapping.get(sub, []),
            "status": cyma.subdomain_status.get(sub, {})
        })
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\033[92m[+] JSON results written to {json_file}\033[0m")

    # CSV results
    csv_file = f"{output_base}.csv"
    with open(csv_file, "w", encoding="utf-8", newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            "subdomain", "sources", "dns_resolves", "http", "https",
            "http_status", "https_status", "active", "http_title", "https_title", "redirect_url", "screenshots"
        ])
        for sub in subdomains:
            sources = ",".join(source_mapping.get(sub, []))
            status = cyma.subdomain_status.get(sub, {})
            screenshots = status.get("screenshots", {})
            writer.writerow([
                sub, sources,
                status.get("dns_resolves", False),
                status.get("http", False),
                status.get("https", False),
                status.get("http_status", ""),
                status.get("https_status", ""),
                status.get("active", ""),
                status.get("http_title", ""),
                status.get("https_title", ""),
                status.get("redirect_url", ""),
                screenshots
            ])
    print(f"\033[92m[+] CSV results written to {csv_file}\033[0m")

    # HTML results (NEW)
    html_file = f"{output_base}.html"
    save_html_report(
        subdomains=subdomains,
        source_mapping=source_mapping,
        subdomain_status=cyma.subdomain_status,
        output_file=html_file,
        report_title=f"Cyma Intelligence Subdomain Report for {args.domain}"
    )
    print(f"\033[92m[+] HTML report written to {html_file}\033[0m")

    print("\033[95m[*] Cyma Intelligence run complete.\033[0m")

if __name__ == "__main__":
    main()