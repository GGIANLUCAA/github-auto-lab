"""Read-only public supplier CSV monitor. No secrets; no production writes."""
import argparse, csv, io, json, os, re, sys, unittest, hashlib
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import build_opener, Request, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

HOST="s.silverbene.com"
URLS={"catalog":"https://s.silverbene.com/shopify/excel_simple",
      "inventory":"https://s.silverbene.com/shopify/excel_stock"}
AGENT="AutoLabPublicMonitor/1.0"
MAX_BYTES=25*1024*1024
MAX_ROWS=200_000
ALIASES={
    "sku":("sku","variant sku","product sku","item sku","item number","product code","product no","model","item code","style number"),
    "title":("title","name","product name","product title","item name"),
    "price":("variant cost","price","variant price","retail price","unit price","selling price","product price"),
    "suggested":("suggest price","suggested price","suggested retail price"),
    "stock":("stock number","stock","qty","quantity","inventory","inventory quantity","available","available quantity","variant inventory qty","stock quantity","inventory qty","real stock","stock qty"),
    "currency":("currency","currency code"),
}
def norm(s): return re.sub(r"[^a-z0-9]+"," ",s.lower()).strip()
class Redirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        check_url(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def check_url(url):
    p=urlsplit(url)
    if p.scheme!="https" or p.hostname!=HOST or p.username or p.password or p.port not in (None,443):
        raise ValueError("unapproved URL")
def pull(url,limit=MAX_BYTES):
    check_url(url)
    with build_opener(Redirect()).open(Request(url,headers={"User-Agent":AGENT,"Accept":"text/csv,text/plain,*/*"}),timeout=30) as r:
        if int(r.headers.get("Content-Length","0") or "0")>limit: raise ValueError("size limit")
        raw=r.read(limit+1)
        if len(raw)>limit: raise ValueError("size limit")
        return raw
def robots():
    p=RobotFileParser()
    try:
        p.parse(pull("https://"+HOST+"/robots.txt",256_000).decode("utf-8","replace").splitlines())
    except HTTPError as e:
        if e.code==404: p.parse([])
        else: raise
    return p
def decimal(s,integer=False):
    s=s.strip()
    if not s: return None
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]{1,6})?",s): return None
    try:
        n=Decimal(s)
        if integer and n!=n.to_integral_value(): return None
        return str(int(n)) if integer else format(n.normalize(),"f")
    except InvalidOperation: return None
def parse(raw,kind):
    if len(raw)>MAX_BYTES: raise ValueError("size limit")
    if raw.startswith(b"PK") or raw.lstrip().startswith(b"<"): raise ValueError("not plain CSV")
    try: content=raw.decode("utf-8-sig")
    except UnicodeDecodeError: content=raw.decode("utf-16") if raw.startswith((b"\xff\xfe",b"\xfe\xff")) else raw.decode("gb18030")
    if content.lstrip().startswith("<"): raise ValueError("HTML instead of CSV")
    try: dialect=csv.Sniffer().sniff(content[:16000],delimiters=",;\t")
    except csv.Error: dialect=csv.excel
    reader=csv.DictReader(io.StringIO(content),dialect=dialect)
    headings=reader.fieldnames or []
    if len(headings)>200: raise ValueError("too many columns")
    index={norm(h):h for h in headings}
    mapping={k:next((index[x] for x in aliases if x in index),None) for k,aliases in ALIASES.items()}
    wanted="price" if kind=="catalog" else "stock"
    info={"headers":[re.sub(r"[^a-zA-Z0-9 _./-]","?",h)[:70] for h in headings],"mapping":mapping}
    if not mapping["sku"] or not mapping[wanted]:
        return {"status":"SCHEMA_UNKNOWN",**info,"records":{}}
    records={}; rows=0; invalid=0; duplicates=0; conflicts=0; excluded=set(); reasons={}
    for row in reader:
        rows+=1
        if rows>MAX_ROWS: raise ValueError("row limit")
        key=(row.get(mapping["sku"]) or "").strip()
        raw_value=(row.get(mapping[wanted]) or "").strip()
        val=decimal(raw_value,kind=="inventory")
        if not key or len(key)>180 or val is None:
            reason="missing_sku" if not key else "long_sku" if len(key)>180 else "missing_value" if not raw_value else "negative_value" if raw_value.startswith("-") else "non_numeric_or_fractional"
            reasons[reason]=reasons.get(reason,0)+1
            if key: excluded.add(key)
            invalid+=1; continue
        item={wanted:val}
        if kind=="catalog":
            item["currency"]=(row.get(mapping["currency"]) or "").strip().upper()[:12] or None
            item["suggested_price"]=decimal(row.get(mapping["suggested"]) or "")
            item["price_field"]=mapping["price"]
        if key in records:
            duplicates+=1
            if records[key]!=item: conflicts+=1; excluded.add(key)
        else: records[key]=item
    for key in excluded: records.pop(key,None)
    status="FETCHED" if records and not conflicts and invalid==0 else "PARTIAL_VALIDATED" if records else "REVIEW_REQUIRED"
    return {"status":status,**info,"rows":rows,"invalid":invalid,"invalid_reasons":reasons,"duplicates":duplicates,"conflicts":conflicts,"excluded_skus":len(excluded),"records":records}
def compare(a,b,kind):
    key="price" if kind=="catalog" else "stock"
    overlap=a.keys() & b.keys()
    changes=[]
    for sku in sorted(overlap):
        old,new=a[sku],b[sku]
        if kind=="catalog" and (old.get("currency")!=new.get("currency") or old.get("price_field")!=new.get("price_field")): continue
        if old[key]!=new[key]:
            event="price_up" if Decimal(new[key])>Decimal(old[key]) else "price_down"
            if kind=="inventory":
                event="restocked" if Decimal(old[key])==0<Decimal(new[key]) else "out_of_stock" if Decimal(new[key])==0<Decimal(old[key]) else "quantity_changed"
            changes.append({"sku":sku,"event":event,"before":old[key],"after":new[key]})
    return {"new":sorted(b.keys()-a.keys()),"not_seen":sorted(a.keys()-b.keys()),"changes":changes}
class Test(unittest.TestCase):
    def test_inventory(self):
        a=parse(b"SKU,Quantity\nA,0\nB,4\n","inventory")
        b=parse(b"SKU,Quantity\nA,2\nB,0\nC,1\n","inventory")
        diff=compare(a["records"],b["records"],"inventory")
        self.assertEqual(diff["new"],["C"])
        self.assertEqual([x["event"] for x in diff["changes"]],["restocked","out_of_stock"])
    def test_price(self):
        a=parse(b"SKU,Price,Currency\nA,10.00,USD\nB,20,USD\n","catalog")
        b=parse(b"SKU,Price,Currency\nA,9.5,USD\nB,21,USD\n","catalog")
        self.assertEqual([x["event"] for x in compare(a["records"],b["records"],"catalog")["changes"]],["price_down","price_up"])
    def test_supplier_schema(self):
        a=parse(b"Variant SKU,Variant Cost,Suggest Price\nA,12.5,35\n","catalog")
        self.assertEqual(a["records"]["A"]["price"],"12.5")
        self.assertEqual(a["records"]["A"]["suggested_price"],"35")
        b=parse(b"SKU,STOCK_NUMBER\nA,10\n","inventory")
        self.assertEqual(b["records"]["A"]["stock"],"10")
    def test_bad(self):
        self.assertEqual(parse(b"SKU,Price\nA,1\nA,2\n","catalog")["status"],"REVIEW_REQUIRED")
        partial=parse(b"SKU,STOCK_NUMBER\nA,4\nB,\nC,-1\n","inventory")
        self.assertEqual(partial["status"],"PARTIAL_VALIDATED")
        self.assertEqual(list(partial["records"]),["A"])
        self.assertEqual(parse(b"Name,Foo\nx,y\n","catalog")["status"],"SCHEMA_UNKNOWN")
        with self.assertRaises(ValueError): parse(b"<html>","catalog")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--baseline",type=Path); p.add_argument("--output",type=Path)
    p.add_argument("--catalog-file",type=Path);p.add_argument("--inventory-file",type=Path)
    args=p.parse_args()
    tests=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Test))
    if not tests.wasSuccessful(): return 1
    r={"time":datetime.now(timezone.utc).isoformat(),"fixture":"PASS","feeds":{}}
    previous=json.loads(args.baseline.read_text()) if args.baseline else {}
    rp=None
    for kind,url in URLS.items():
        try:
            local=getattr(args,kind+"_file")
            if local:
                if local.stat().st_size>MAX_BYTES: raise ValueError("size limit")
                raw=local.read_bytes()
            else:
                if rp is None: rp=robots()
                if not rp.can_fetch(AGENT,url):
                    r["feeds"][kind]={"status":"ROBOTS_DISALLOWED"};continue
                raw=pull(url)
            data=parse(raw,kind)
            data["sha256"]=hashlib.sha256(raw).hexdigest()
            data["bytes"]=len(raw)
            old=previous.get("feeds",{}).get(kind,{})
            if data["status"] in ("FETCHED","PARTIAL_VALIDATED") and old.get("status") in ("FETCHED","PARTIAL_VALIDATED"):
                data["diff"]=compare(old["records"],data["records"],kind)
                if "PARTIAL_VALIDATED" in (data["status"],old["status"]):
                    data["diff"]["new"]=[]; data["diff"]["not_seen"]=[]
            r["feeds"][kind]=data
        except HTTPError as e: r["feeds"][kind]={"status":"HTTP_ERROR","code":e.code}
        except (ValueError,UnicodeError,URLError,TimeoutError,csv.Error) as e:
            r["feeds"][kind]={"status":"UNAVAILABLE","error":type(e).__name__}
    if args.output: args.output.write_text(json.dumps(r,ensure_ascii=True,indent=2))
    brief={"time":r["time"],"fixture":r["fixture"],"feeds":{}}
    for kind,data in r["feeds"].items():
        brief["feeds"][kind]={k:v for k,v in data.items() if k not in ("records","diff")}
        brief["feeds"][kind]["record_count"]=len(data.get("records",{}))
        if "diff" in data: brief["feeds"][kind]["diff_counts"]={k:len(v) for k,v in data["diff"].items()}
    brief["matched_verified_skus"]=len(r["feeds"].get("catalog",{}).get("records",{}).keys() & r["feeds"].get("inventory",{}).get("records",{}).keys())
    payload=json.dumps(brief,ensure_ascii=True)
    print("CSV_REPORT "+payload)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        # escape as code; never publish raw products, prices, stock, or local snapshots
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as out: out.write("## CSV monitor\n\n    "+payload+"\n")
    return 0 if all(x["status"]=="FETCHED" for x in r["feeds"].values()) else 1
if __name__=="__main__": raise SystemExit(main())
