import os

def save_html_report(subdomains, source_mapping, subdomain_status, output_file="results.html", report_title="Scan Report"):
    # Sort subdomains by status code first, then by page title
    def get_sort_key(subdomain):
        status = subdomain_status.get(subdomain, {})

        # Get the primary status code (prefer HTTPS over HTTP)
        if status.get("https_status"):
            primary_status = status["https_status"]
        elif status.get("http_status"):
            primary_status = status["http_status"]
        else:
            primary_status = 999  # No status, put at the end

        # Get the title (prefer HTTPS title over HTTP title)
        title = status.get("https_title") or status.get("http_title") or "zzzz_No_Title"

        # Return tuple for sorting: (status_code, page_title lowercase)
        return (primary_status, title.lower())

    # Sort the subdomains
    sorted_subdomains = sorted(subdomains, key=get_sort_key)

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(f"""
        <html>
        <head>
            <title>{report_title}</title>
            <style>
                body {{ font-family: Arial, sans-serif; background: #f6f6f7; color: #222; }}
                h1 {{ color: #3847a4; }}
                .subdomain-block {{ border:1px solid #bbb; background:#fff; margin:18px 0; padding:16px; border-radius:8px; }}
                h2 {{ color: #2c3e50; }}
                .status-info {{ 
                    background: #f8f9fa; 
                    padding: 8px 12px; 
                    border-left: 4px solid #007bff; 
                    margin: 10px 0;
                    border-radius: 4px;
                }}
                .status-200 {{ border-left-color: #28a745; }}
                .status-300 {{ border-left-color: #ffc107; }}
                .status-400 {{ border-left-color: #fd7e14; }}
                .status-500 {{ border-left-color: #dc3545; }}
                .status-none {{ border-left-color: #6c757d; }}
                .header-table {{ border-collapse: collapse; width: 80%; }}
                .header-table th, .header-table td {{ border: 1px solid #bbb; padding: 6px 10px; }}
                .header-table th {{ background: #eee; }}
                .screenshot-img {{ max-width:650px; border:2px solid #222; margin-top:10px; }}
                .no-data {{ color: #888; font-style: italic; }}
                .sort-info {{ 
                    background: #e9ecef; 
                    padding: 12px; 
                    border-radius: 6px; 
                    margin: 20px 0;
                    font-size: 0.9em;
                }}
            </style>
        </head>
        <body>
        """)
        
        f.write(f"<h1>{report_title}</h1>\n")
        
        # Add sorting information
        f.write("""
        <div class='sort-info'>
            <strong>📊 Sorting Information:</strong> Subdomains are sorted by HTTP/HTTPS status code (ascending), 
            then alphabetically by page title. HTTPS status/title is prioritized over HTTP when both are available.
        </div>
        """)

        current_status_group = None
        
        for sub in sorted_subdomains:
            status = subdomain_status.get(sub, {})
            
            # Determine primary status for grouping
            if status.get("https_status"):
                primary_status = status["https_status"]
                protocol = "HTTPS"
            elif status.get("http_status"):
                primary_status = status["http_status"]
                protocol = "HTTP"
            else:
                primary_status = "No Response"
                protocol = "N/A"
            
            # Add status group header if changed
            if primary_status != current_status_group:
                current_status_group = primary_status
                status_class = ""
                if isinstance(primary_status, int):
                    if 200 <= primary_status < 300:
                        status_class = "status-200"
                    elif 300 <= primary_status < 400:
                        status_class = "status-300"
                    elif 400 <= primary_status < 500:
                        status_class = "status-400"
                    elif primary_status >= 500:
                        status_class = "status-500"
                else:
                    status_class = "status-none"
                
                f.write(f"""
                <div class='status-info {status_class}'>
                    <strong>🚦 Status Group: {primary_status}</strong>
                    {f"({protocol})" if protocol != "N/A" else ""}
                </div>
                """)
            
            # Determine the URL to use
            url = f"http://{sub}" if status.get("http") else f"https://{sub}"
            title = status.get("https_title") or status.get("http_title") or "No Title"
            headers = status.get("http_headers") or status.get("https_headers") or {}
            
            # Get screenshot
            screenshot = None
            if status.get("screenshots", {}).get("http"):
                screenshot = status["screenshots"]["http"]
                url = f"http://{sub}"
            elif status.get("screenshots", {}).get("https"):
                screenshot = status["screenshots"]["https"]
                url = f"https://{sub}"

            f.write(f"<div class='subdomain-block'>\n")
            f.write(f"<h2>{sub}</h2>\n")
            
            # Add status information
            status_info = []
            if status.get("http_status"):
                status_info.append(f"HTTP: {status['http_status']}")
            if status.get("https_status"):
                status_info.append(f"HTTPS: {status['https_status']}")
            if not status_info:
                status_info.append("No Response")
            
            f.write(f"<p><strong>Status:</strong> {' | '.join(status_info)}</p>\n")
            f.write(f"<p><strong>URL:</strong> <a href='{url}' target='_blank'>{url}</a></p>\n")
            f.write(f"<p><strong>Page Title:</strong> {title}</p>\n")
            f.write(f"<p><strong>Active:</strong> {status.get('active', 'Unknown')}</p>\n")
            f.write(f"<p><strong>DNS Resolves:</strong> {status.get('dns_resolves', False)}</p>\n")
            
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
    print(f"\033[92m[+] HTML report written to {output_file} (sorted by status code + page title)\033[0m")
