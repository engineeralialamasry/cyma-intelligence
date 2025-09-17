import re
import os
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.common.exceptions import TimeoutException, WebDriverException
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

def format_duration(seconds):
    if seconds < 1:
        return f"{seconds:.2f} seconds"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    else:
        minutes = int(seconds // 60)
        remaining_seconds = seconds % 60
        return f"{minutes}m {remaining_seconds:.1f}s"

def extract_title_from_html(html_content):
    try:
        title_match = re.search(r'<title[^>]*>([^<]*)</title>', html_content, re.IGNORECASE)
        if title_match:
            title = title_match.group(1).strip()
            return title[:100] if title else "No Title"
        return "No Title"
    except Exception:
        return "No Title"

def take_screenshot(url, save_path, wait_time=5):
    options = Options()
    options.add_argument('--headless')
    options.add_argument('--headless=new')
    options.add_argument('--window-size=1200,900')
    options.add_argument('--disable-gpu')
    options.add_argument('--no-sandbox')
    options.add_argument('--disable-dev-shm-usage')
    options.add_argument('--ignore-certificate-errors')
    options.add_argument('--allow-insecure-localhost')
    options.add_argument('--disable-infobars')
    options.add_argument('--disable-notifications')
    options.add_argument('--disable-extensions')
    options.add_argument('--disable-popup-blocking')
    driver = None
    try:
        driver = webdriver.Chrome(options=options)
        driver.set_page_load_timeout(20)
        driver.get(url)
        try:
            WebDriverWait(driver, wait_time).until(
                EC.presence_of_element_located(("tag name", "body"))
            )
        except TimeoutException:
            pass
        driver.save_screenshot(save_path)
        return True
    except Exception as e:
        print(f"Error taking screenshot for {url}: {e}")
        if driver:
            try:
                driver.save_screenshot(save_path)
                return True
            except Exception:
                return False
        return False
    finally:
        if driver:
            driver.quit()

def save_html_report(subdomains, source_mapping, subdomain_status, output_file, report_title="Scan Report"):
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
    <h2>Subdomains</h2>
    <table>
        <tr>
            <th>Subdomain</th>
            <th>Page Title</th>
            <th>Redirect URL</th>
            <th>Screenshots</th>
        </tr>
    """

    for sub in subdomains:
        status = subdomain_status.get(sub, {})
        screenshots = status.get("screenshots", {})
        screenshot_html = ""
        if isinstance(screenshots, dict):
            for proto, img_path in screenshots.items():
                if img_path and os.path.exists(img_path):
                    rel_path = os.path.relpath(img_path, os.path.dirname(output_file))
                    screenshot_html += f'<div><b>{proto.upper()}:</b><br><img src="{rel_path}" class="screenshot"></div>'
                elif img_path and (img_path.startswith("http://") or img_path.startswith("https://")):
                    screenshot_html += f'<div><b>{proto.upper()}:</b><br><img src="{img_path}" class="screenshot"></div>'
        elif isinstance(screenshots, list):
            for img_path in screenshots:
                if img_path and os.path.exists(img_path):
                    rel_path = os.path.relpath(img_path, os.path.dirname(output_file))
                    screenshot_html += f'<img src="{rel_path}" class="screenshot">'
                elif img_path and (img_path.startswith("http://") or img_path.startswith("https://")):
                    screenshot_html += f'<img src="{img_path}" class="screenshot">'
        elif isinstance(screenshots, str):
            if screenshots and os.path.exists(screenshots):
                rel_path = os.path.relpath(screenshots, os.path.dirname(output_file))
                screenshot_html += f'<img src="{rel_path}" class="screenshot">'
            elif screenshots and (screenshots.startswith("http://") or screenshots.startswith("https://")):
                screenshot_html += f'<img src="{screenshots}" class="screenshot">'

        page_title = "No Title"
        if status.get('http_title'):
            page_title = status.get('http_title')
        elif status.get('https_title'):
            page_title = status.get('https_title')

        html_content += (
            f"<tr>"
            f"<td>{sub}</td>"
            f"<td>{page_title}</td>"
            f"<td>{status.get('redirect_url', '')}</td>"
            f"<td>{screenshot_html}</td>"
            f"</tr>"
        )
    html_content += "</table></body></html>"
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        return True
    except Exception as e:
        print(f"Error saving HTML report to {output_file}: {e}")
        return False