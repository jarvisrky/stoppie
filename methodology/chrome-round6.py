import sys, json
from playwright.sync_api import sync_playwright
u, s = sys.argv[1], json.loads(sys.argv[2])
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", headless=False, args=["--no-proxy-server"])
    g = b.new_page(); g.set_default_timeout(20000); w = lambda: g.wait_for_timeout(int(s["pause"] * 1000))
    g.goto(u); w(); page = 1
    for x in s["steps"]:
        if x == "item": g.goto(u + f"products?page={page}"); w(); g.locator("a[href^='/product/']").nth(s["n"] % 10).click()
        elif x == "next": g.goto(u + f"products?page={page}"); page = min(page + 1, 6); g.goto(u + f"products?page={page}")
        elif x == "search": g.goto(u); g.fill("[name=q]", ["blue paint", "bolt 10", "o'ring", "hammer"][s["n"] % 4]); g.click("text=Search")
        elif x == "wrongpw": g.goto(u + "login"); g.fill("[name=user]", "pat"); g.fill("[name=password]", "Summer-1"); g.click("#go")
        elif x == "typo": g.goto(u + ["abuot", "produts", "contcat", "logn"][s["n"] % 4])
        elif x == "about": g.goto(u + "about")
        w()
    b.close()
