"""Read-only public trend-feed check; never posts, follows or sends messages."""
import json, os, re, urllib.request, urllib.error, urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

GEO = ("US", "GB")
WORDS = re.compile(r"\b(jewelry|jewellery|diamond|silver ring|silver necklace|engagement ring|gemstone)\b", re.I)

def parse_feed(raw):
    if len(raw) > 2_000_000 or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("unsafe or oversized feed")
    root = ET.fromstring(raw)
    if root.tag != "rss" or root.find("channel") is None:
        raise ValueError("invalid RSS feed")
    titles = [(item.findtext("title") or "").strip()[:200] for item in root.iter("item")]
    return {"items": len(titles), "jewelry_matches": [title for title in titles if WORDS.search(title)]}

def fetch(geo):
    if geo not in GEO: raise ValueError("unsupported geo")
    url="https://trends.google.com/trending/rss?geo="+geo
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"AutoLab public RSS check/1.0"})
        with urllib.request.urlopen(req,timeout=15) as response:
            if urllib.parse.urlparse(response.geturl()).hostname!="trends.google.com":
                return {"geo":geo,"status":"UNEXPECTED_REDIRECT"}
            result=parse_feed(response.read(2_000_001))
        return {"geo":geo,"status":"FETCHED" if result["items"] else "EMPTY_FEED",**result}
    except urllib.error.HTTPError as ex:
        return {"geo":geo,"status":"HTTP_ERROR","http_status":ex.code}
    except (ValueError,ET.ParseError,urllib.error.URLError,TimeoutError) as ex:
        return {"geo":geo,"status":"UNAVAILABLE","error":type(ex).__name__}

if __name__=="__main__":
    fixture=b"<rss><channel><item><title>silver ring</title></item><item><title>weather</title></item></channel></rss>"
    assert parse_feed(fixture)=={"items":2,"jewelry_matches":["silver ring"]}
    report={"timestamp":datetime.now(timezone.utc).isoformat(),"fixture":"PASS","source":"Google Trends Trending Now public RSS","regions":[fetch(g) for g in GEO],"limits":"General top trends only, not a niche demand measure. No matches does not mean no demand."}
    payload=json.dumps(report,ensure_ascii=True)
    print("PUBLIC_SIGNAL_REPORT "+payload)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as out:
            out.write("## Public trend feed check\n\n    "+payload+"\n")
    raise SystemExit(0 if any(x["status"]=="FETCHED" for x in report["regions"]) else 1)
