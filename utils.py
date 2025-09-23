import re
import os
import time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

# Format duration into human-readable string
def format_duration(seconds):
    if seconds is None:
        return "N/A"
    if seconds < 1:
        return f"{seconds:.2f} seconds"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    else:
        minutes = int(seconds // 60)
        remaining_seconds = seconds % 60
        return f"{minutes}m {remaining_seconds:.1f}s"

# Extract title from raw HTML
def extract_title_from_html(html_content):
    try:
        title_match = re.search(r'<title[^>]*>([^<]*)</title>', html_content, re.IGNORECASE)
        if title_match:
            title = title_match.group(1).strip()
            return title[:100] if title else "No Title"
        return "No Title"
    except Exception:
        return "No Title"

# Take screenshot of a page and measure fetch duration
def take_screenshot(url, save_path, wait_time=5, page_timeout=60):
    """
    Capture a screenshot of a given URL using headless Chrome.

    Args:
        url (str): target website URL.
        save_path (str): file path where screenshot will be saved.
        wait_time (int, optional): max seconds to wait for <body> to load (default=5).
        page_timeout (int, optional): max seconds to wait for page load in driver.get (default=60).

    Returns:
        dict: {
            "success": bool,
            "duration": float or None,
            "title": str or None,
            "screenshot_path": str or None,
            "error": str or None
        }
    """
    options = Options()
    options.add_argument('--headless')
    options.add_argument('--window-size=1280,800')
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
    start_time = None
    duration = None
    title = None

    try:
        driver = webdriver.Chrome(options=options)
        driver.set_page_load_timeout(page_timeout)

        # Start timing
        start_time = time.time()
        driver.get(url)

        # Wait for <body> up to wait_time
        try:
            WebDriverWait(driver, wait_time).until(
                EC.presence_of_element_located(("tag name", "body"))
            )
        except TimeoutException:
            pass  # continue even if timeout

        duration = time.time() - start_time

        # Extract title
        try:
            html = driver.page_source or ""
            title = extract_title_from_html(html)
        except Exception:
            title = "No Title"

        # Ensure folder exists
        os.makedirs(os.path.dirname(save_path) or ".", exist_ok=True)
        driver.save_screenshot(save_path)

        return {
            "success": True,
            "duration": duration,
            "title": title,
            "screenshot_path": save_path,
            "error": None
        }

    except Exception as e:
        if start_time:
            try:
                duration = time.time() - start_time
            except Exception:
                duration = None

        screenshot_path = None
        if driver:
            try:
                os.makedirs(os.path.dirname(save_path) or ".", exist_ok=True)
                driver.save_screenshot(save_path)
                screenshot_path = save_path
            except Exception:
                screenshot_path = None

        return {
            "success": False,
            "duration": duration,
            "title": title,
            "screenshot_path": screenshot_path,
            "error": str(e)
        }

    finally:
        if driver:
            try:
                driver.quit()
            except Exception:
                pass


"""
Utility functions:

1. format_duration(seconds)
    - Input:
        seconds (float): duration in seconds.
    - Output:
        str: human-readable string representation of the duration
             (e.g. "0.53 seconds", "2m 15.6s", "N/A").

2. extract_title_from_html(html_content)
    - Input:
        html_content (str): raw HTML content of a page.
    - Output:
        str: the <title> of the page if found (max 100 chars),
             or "No Title" if not found or on error.

3. take_screenshot(url, save_path, wait_time=5, page_timeout=60)
    - Inputs:
        url (str): the website URL to capture.
        save_path (str): file path where the screenshot will be saved.
        wait_time (int, optional): seconds to wait for the page body to load (default: 5).
        page_timeout (int, optional): max seconds to allow driver.get before TimeoutException (default: 60).
    - Output:
        dict: {
            "success": bool,
            "duration": float or None,
            "title": str or None,
            "screenshot_path": str or None,
            "error": str or None
        }
"""
