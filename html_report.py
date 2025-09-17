import os

def save_html_report(subdomains, source_mapping, subdomain_status, output_file="results.html"):
    with open(output_file, "w", encoding="utf-8") as f:
        # HTML head and style
        f.write("""
        <html>
        <head>
            <title>Cyma Intelligence Report</title>
            <style>
                body { font-family: Arial, sans-serif; background: #f6f6f7; color: #222; }
                h1 { color: #3847a4; }
                .subdomain-block { border:1px solid #bbb; background:#fff; margin:18px 0; padding:16px; border-radius:8px; }
                h2 { color: #2c3e50; }
                .header-table { border-collapse: collapse; width: 80%; }
                .header-table th, .header-table td { border: 1px solid #bbb; padding: 6px 10px; }
                .header-table th { background: #eee; }
                .screenshot-img { max-width:1200px; border:2px solid #222; margin-top:10px; }
                .no-data { color: #888; font-style: italic; }
            </style>
        </head>
        <body>
        """)
        f.write("<h1>Cyma Intelligence HTML Report</h1>\n")

        for sub in subdomains:
            status = subdomain_status.get(sub, {})
            url = f"http://{sub}" if status.get("http") else f"https://{sub}"
            title = status.get("http_title") or status.get("https_title") or "No Title"
            headers = status.get("http_headers") or status.get("https_headers") or {}
            screenshot = None
            if status.get("screenshots", {}).get("http"):
                screenshot = status["screenshots"]["http"]
                url = f"http://{sub}"
            elif status.get("screenshots", {}).get("https"):
                screenshot = status["screenshots"]["https"]
                url = f"https://{sub}"

            f.write(f"<div class='subdomain-block'>\n")
            f.write(f"<h2>{sub}</h2>\n")
            f.write(f"<p><strong>URL:</strong> <a href='{url}' target='_blank'>{url}</a></p>\n")
            f.write(f"<p><strong>Page Title:</strong> {title}</p>\n")
            f.write("<p><strong>Server Response Headers:</strong></p>\n")
            if headers:
                f.write("<table class='header-table'><tr><th>Header</th><th>Value</th></tr>")
                for k, v in headers.items():
                    f.write(f"<tr><td>{k}</td><td>{v}</td></tr>\n")
                f.write("</table>\n")
            else:
                f.write("<span class='no-data'>No headers found.</span>\n")
            if screenshot and os.path.isfile(screenshot):
                rel_path = os.path.relpath(screenshot, os.path.dirname(output_file))
                f.write(f"<p><img class='screenshot-img' src='{rel_path}' alt='Screenshot for {sub}'></p>\n")
            else:
                f.write("<p class='no-data'>No screenshot available.</p>\n")
            f.write("</div>\n")

        f.write("</body></html>")
    print(f"\033[92m[+] HTML report written to {output_file}\033[0m")