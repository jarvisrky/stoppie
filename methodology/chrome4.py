import sys, json, random
from playwright.sync_api import sync_playwright
u, s = sys.argv[1], json.loads(sys.argv[2])
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", headless=False, args=["--no-proxy-server"])
    g = b.new_page(viewport={"width": s["w"], "height": 800}); w = lambda: g.wait_for_timeout(int(s["pause"] * 1000))
    g.goto(u); w()
    for x in s["steps"]:
        if x == "about": g.goto(u); g.click("text=About")
        elif x == "home": g.goto(u)
        elif x == "api": g.goto(u); g.click("text=API")
        elif x == "orders": g.goto(u + "api/v1/orders")
        elif x == "login": g.goto(u); g.click("text=Staff login")
        elif x == "wrongpw": g.goto(u + "login"); g.fill("[name=user]", "pat"); g.fill("[name=password]", "Summer-1"); g.click("button")
        elif x == "typo": g.goto(u + random.choice(["abuot", "contcat", "logn", "prices", "hours", "locations"]))
        elif x == "reload": g.reload()
        w()
    b.close()
