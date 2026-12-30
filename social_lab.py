"""Social growth tooling capability tests: no live accounts, no automated interactions."""
import os, json, sys
import lab
PROJECTS={
 "gramaddict":{"repo":"GramAddict/bot","note":"Source and dependency preflight only. No account or device interaction."},
 "instaloader":{"repo":"instaloader/instaloader","package":"instaloader","module":"instaloader","kind":"python","note":"Synthetic post caption analysis: tags and mentions. No Instagram calls."},
 "uiautomator2":{"repo":"openatx/uiautomator2","package":"uiautomator2","module":"uiautomator2","kind":"python","note":"Offline Android selector creation for calculator fixture; no real phone or app."},
 "meta-sdk":{"repo":"meta/facebook-python-business-sdk","package":"facebook-business","module":"facebook_business","kind":"python","note":"Offline recognition of official Instagram Business Discovery and Insights fields. No token, API call or ad."},
}
lab.FUNCTIONAL.update({
"instaloader": """
from instaloader import Post
node={'shortcode':'fixture','edge_media_to_caption':{'edges':[{'node':{'text':'Silver ring #SterlingSilver #Jewelry @fixture_creator'}}]}}
p=Post(None,node)
assert p.caption_hashtags==['sterlingsilver','jewelry']
assert p.caption_mentions==['fixture_creator']
assert Post(None,{'shortcode':'blank'}).caption_hashtags==[]
""",
"uiautomator2": """
from uiautomator2._selector import Selector
s=Selector(text='1',className='android.widget.Button')
assert s['text']=='1'
assert s['className']=='android.widget.Button'
assert s['mask']!=0
""",
"facebook_business": """
from facebook_business.adobjects.iguser import IGUser
assert IGUser.Field.business_discovery=='business_discovery'
assert IGUser.Field.followers_count=='followers_count'
assert IGUser.Field.username=='username'
assert callable(IGUser.get_insights)
""",
})
def main(name):
    p=PROJECTS[name];r={"project":name,"scope":p["note"],"status":"PREFLIGHT_ONLY"}
    try:
        r["preflight"]=lab.preflight(p["repo"])
        ls=r["preflight"]["source_dependency_scan"]["status"]
        if r["preflight"]["archived"] or ls in {"FINDINGS","UNAVAILABLE"}:
            r["status"]="BLOCKED_SECURITY"
        elif "package" in p:
            r.update(lab.python_smoke(p))
    except Exception as e:
        r.update(status="INCOMPLETE",error=type(e).__name__)
        if isinstance(e,lab.StageError):r.update(failed_stage=e.stage,diagnostic=e.hint)
    payload=json.dumps(r,ensure_ascii=True,separators=(",",":"))
    print("SOCIAL_LAB_REPORT "+payload)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as out:out.write("## "+name+"\n\n    "+payload+"\n")
    return 0 if r["status"] in {"PASS_LIMITED","PREFLIGHT_ONLY"} else 1
if __name__=="__main__":raise SystemExit(main(sys.argv[1]))
