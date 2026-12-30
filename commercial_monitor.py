"""Small public catalogue and trend snapshot; no accounts or paid APIs."""
import argparse, hashlib, json, os, re, unittest
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from urllib.robotparser import RobotFileParser
from pathlib import Path
from public_signals import fetch, GEO

SOURCE="https://silverbene.com/rings.html"
AGENT="AutoLabPublicMonitor/1.0"
HOSTS={"silverbene.com","www.silverbene.com"}
LIMIT=3_000_000

class Redirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urlsplit(newurl).scheme!="https" or urlsplit(newurl).hostname not in HOSTS:
            raise ValueError("redirect outside allowed hosts")
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def get(url):
    if urlsplit(url).scheme!="https" or urlsplit(url).hostname not in HOSTS:
        raise ValueError("source not allowed")
    with build_opener(Redirect()).open(Request(url,headers={"User-Agent":AGENT}),timeout=20) as res:
        data=res.read(LIMIT+1)
        if len(data)>LIMIT: raise ValueError("response too large")
        return data.decode("utf-8","replace")

class Products(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.products={}; self.link=None; self.parts=[]; self.card=None
    def handle_starttag(self,tag,attributes):
        a=dict(attributes); classes=(a.get("class") or "").split()
        if "product-item-info" in classes:
            self.card=None
        if tag=="a" and "product-item-link" in classes:
            link=urljoin(SOURCE,a.get("href") or "")
            if urlsplit(link).scheme=="https" and urlsplit(link).hostname in HOSTS:
                self.link=link.split("#")[0].split("?")[0]; self.parts=[]
        if self.card and "data-price-amount" in a and a.get("data-price-type")=="finalPrice":
            value=a["data-price-amount"]
            if re.fullmatch(r"\d+(?:\.\d{1,4})?",value or ""):
                self.products[self.card]["listed_price"]=value
    def handle_data(self,data):
        if self.link: self.parts.append(data)
    def handle_endtag(self,tag):
        if tag=="a" and self.link:
            title=" ".join(" ".join(self.parts).split())[:160]
            if title:
                self.card=self.link
                self.products[self.link]={"title":title,"listed_price":None}
            self.link=None

def parse(raw):
    p=Products(); p.feed(raw)
    return dict(sorted(p.products.items()))

def compare(old,new):
    return {"new":sorted(new.keys()-old.keys()),"not_seen":sorted(old.keys()-new.keys()),
      "prices_changed":[{"url":k,"before":old[k]["listed_price"],"after":new[k]["listed_price"]}
      for k in sorted(old.keys() & new.keys()) if old[k]["listed_price"] is not None
      and new[k]["listed_price"] is not None and old[k]["listed_price"]!=new[k]["listed_price"]]}

def catalogue():
    try:
        robots=RobotFileParser()
        robots.parse(get("https://silverbene.com/robots.txt").splitlines())
        if not robots.can_fetch(AGENT,SOURCE): return {"status":"ROBOTS_DISALLOWED"}
        products=parse(get(SOURCE))
        if not products: return {"status":"NO_PRODUCT_MARKUP"}
        return {"status":"FETCHED","count":len(products),"prices_found":sum(p["listed_price"] is not None for p in products.values()),
          "products":products,"fingerprint":hashlib.sha256(json.dumps(products,sort_keys=True).encode()).hexdigest()}
    except HTTPError as e: return {"status":"HTTP_ERROR","code":e.code}
    except (ValueError,URLError,TimeoutError) as e: return {"status":"UNAVAILABLE","error":type(e).__name__}

class Tests(unittest.TestCase):
    def test_change(self):
        def html(name,price):
            return '<div class="product-item-info"><a class="product-item-link" href="/ring.html">'+name+'</a><span data-price-type="finalPrice" data-price-amount="'+price+'"></span></div>'
        a=parse(html("Silver ring","25.00"))
        b=parse(html("Silver ring","30.00")+html("Ring","30.00").replace("/ring.html","/new.html"))
        change=compare(a,b)
        self.assertEqual(len(change["new"]),1)
        self.assertEqual(change["prices_changed"][0]["after"],"30.00")
        self.assertEqual(compare(a,a)["prices_changed"],[])
        self.assertEqual(len(compare(b,a)["not_seen"]),1)
        self.assertEqual(parse('<a class="product-item-link" href="https://evil.invalid/">X</a>'),{})
    def test_unknown_price(self):
        a=parse('<a class="product-item-link" href="/ring.html">Silver</a>')
        self.assertIsNone(next(iter(a.values()))["listed_price"])

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--baseline",type=Path)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    result=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not result.wasSuccessful(): return 1
    catalog=catalogue()
    r={"time":datetime.now(timezone.utc).isoformat(),"fixture":"PASS","source":SOURCE,"catalogue":catalog,"trends":[fetch(g) for g in GEO],
       "limitations":"Public category page only; missing item is not proof of stockout; prices lack verified currency and may not be wholesale; Google top trends are not niche demand."}
    if args.baseline and catalog["status"]=="FETCHED":
        previous=json.loads(args.baseline.read_text())["catalogue"]
        if previous["status"]=="FETCHED":
            r["changes"]=compare(previous["products"],catalog["products"])
    if args.output: args.output.write_text(json.dumps(r,indent=2))
    # Emit only counts and small public sample, no commercial credentials.
    brief={**r,"catalogue":{k:v for k,v in catalog.items() if k!="products"}}
    if catalog["status"]=="FETCHED":
        brief["catalogue"]["sample"]=list(catalog["products"].values())[:5]
    payload=json.dumps(brief,ensure_ascii=True)
    print("MARKET_REPORT "+payload)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as out:
            out.write("## Public market snapshot\n\n    "+payload+"\n")
    return 0 if catalog["status"]=="FETCHED" and any(t["status"]=="FETCHED" for t in r["trends"]) else 1

if __name__=="__main__": raise SystemExit(main())
