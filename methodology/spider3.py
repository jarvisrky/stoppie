import sys, scrapy
from scrapy.crawler import CrawlerProcess
from scrapy.linkextractors import LinkExtractor
url, obey = sys.argv[1], sys.argv[2] == "obey"
class S(scrapy.Spider):
    name = "s"; start_urls = [url]
    def parse(self, r):
        if "html" in r.headers.get("Content-Type", b"").decode():
            for l in LinkExtractor().extract_links(r): yield r.follow(l, self.parse)
p = CrawlerProcess({"ROBOTSTXT_OBEY": obey, "DOWNLOAD_DELAY": float(sys.argv[3]), "LOG_LEVEL": "ERROR"}); p.crawl(S); p.start()
