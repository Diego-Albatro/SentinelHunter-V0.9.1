from playwright.sync_api import sync_playwright


def capture(url, path):

    with sync_playwright() as p:

        browser = p.chromium.launch()
        page = browser.new_page()

        page.goto(url, timeout=15000)

        page.screenshot(path=path, full_page=True)

        browser.close()