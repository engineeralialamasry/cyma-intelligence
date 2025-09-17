import os
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

def take_screenshot(url, save_path, wait_time=5):
    options = Options()
    options.add_argument('--headless')
    options.add_argument('--window-size=1200,900')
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