import os

def generate_html_report(rows, output_file, report_title="Scan Report"):
    html_content = f"""
    <html>
    <head>
        <title>{report_title}</title>
        <style>
            body {{ font-family: Arial, sans-serif; background: #f4f4f4; }}
            table {{ border-collapse: collapse; margin: 20px 0; background: #fff; }}
            th, td {{ border: 1px solid #ccc; padding: 8px 12px; }}
            th {{ background: #eee; }}
            img.screenshot {{ max-width: 1200px; max-height: 800px; border: 2px solid #222; display: block; }}
        </style>
    </head>
    <body>
    <h1>{report_title}</h1>
    <table>
        <tr>
            <th>URL</th>
            <th>Page Title</th>
            <th>Screenshots</th>
        </tr>
    """
    for row in rows:
        url = row.get('url', '')
        page_title = row.get('page_title', 'No Title')
        screenshot_path = row.get('screenshot', '')
        screenshot_html = ""
        if screenshot_path and os.path.exists(screenshot_path):
            rel_path = os.path.relpath(screenshot_path, os.path.dirname(output_file))
            screenshot_html = f'<img src="{rel_path}" class="screenshot">'
        html_content += (
            f"<tr>"
            f"<td>{url}</td>"
            f"<td>{page_title}</td>"
            f"<td>{screenshot_html}</td>"
            f"</tr>"
        )
    html_content += "</table></body></html>"
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html_content)