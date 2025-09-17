import json
import csv

def save_txt(subdomains, source_mapping, subdomain_status, filename="results.txt"):
    with open(filename, "w", encoding="utf-8") as f:
        for sub in subdomains:
            sources = ",".join(source_mapping.get(sub, []))
            status = subdomain_status.get(sub, {})
            screenshots = status.get('screenshots', {})
            line = (
                f"{sub}\t{sources}\tDNS:{status.get('dns_resolves')}\t"
                f"HTTP:{status.get('http')}\tHTTPS:{status.get('https')}\t"
                f"Active:{status.get('active')}\tScreenshots:{screenshots}\n"
            )
            f.write(line)

def save_json(subdomains, source_mapping, subdomain_status, filename="results.json"):
    results = []
    for sub in subdomains:
        results.append({
            "subdomain": sub,
            "sources": source_mapping.get(sub, []),
            "status": subdomain_status.get(sub, {})
        })
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

def save_csv(subdomains, source_mapping, subdomain_status, filename="results.csv"):
    with open(filename, "w", encoding="utf-8", newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            "subdomain", "sources", "dns_resolves", "http", "https",
            "http_status", "https_status", "active", "http_title", "https_title", "redirect_url", "screenshots"
        ])
        for sub in subdomains:
            sources = ",".join(source_mapping.get(sub, []))
            status = subdomain_status.get(sub, {})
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