"""Manual TrendRadar commerce test, no credentials; public data only."""
import json, tempfile, os, re, urllib.parse, urllib.request, xml.etree.ElementTree as ET
from pathlib import Path
import lab

RULES = """[GLOBAL_FILTER]
/cryptocurrency|bitcoin|minecraft|video game|boxing ring|wrestling ring|ring doorbell|diamond hands/

[WORD_GROUPS]

[Jewelry]
/jewel(?:ry|lery|s)|jewellers?|珠宝|首饰|饰品|bijoux|Schmuck|joyas/

[Materials]
/sterling silver|925 silver|silver jewelry|lab.grown diamond|moissanite|培育钻石|莫桑石|纯银|钻石|diamant/

[Products]
/engagement ring|silver ring|gold ring|necklace|earrings|pendant|bracelet|戒指|项链|耳环|手链/
"""
FIXTURE = [["Sterling silver necklace for winter",True],["培育钻石戒指新趋势",True],["Lab-grown diamond engagement ring",True],["Bitcoin diamond hands rise",False],["Ring doorbell update",False],["Football match today",False]]
PROBE = r"""
import json
from pathlib import Path
from trendradar import __version__
from trendradar.core.frequency import load_frequency_words,matches_word_groups
from trendradar.core.analyzer import calculate_news_weight
d=json.loads(Path('/wheels/input.json').read_text())
groups,filters,global_filters=load_frequency_words('/wheels/keywords.txt')
def matched(t): return matches_word_groups(t,groups,filters,global_filters)
assert all(matched(t)==expected for t,expected in d['fixture'])
weights={'RANK_WEIGHT':0.6,'FREQUENCY_WEIGHT':0.3,'HOTNESS_WEIGHT':0.1}
assert calculate_news_weight({'ranks':[1,2,1],'count':3},3,weights)>calculate_news_weight({'ranks':[9],'count':1},3,weights)
matches={}
for source,items in d['sources'].items():
    selected=[item for item in items if matched(item['title'])]
    matches[source]={'total':len(items),'matched':len(selected),'examples':selected[:4]}
print('TREND_PROBE '+json.dumps({'version':__version__,'fixture_passed':len(d['fixture']),'ranking_test':True,'source_matches':matches},ensure_ascii=True))
"""

def load_public(url, limit=1_500_000):
    req=urllib.request.Request(url,headers={'User-Agent':'GitHub-Auto-Lab/1.0','Accept':'application/json, application/rss+xml, text/xml'})
    with urllib.request.urlopen(req,timeout=12) as res:
        data=res.read(limit+1)
    if len(data)>limit: raise ValueError('response limit')
    return data

def normalize_item(title,url,domain=None):
    if not isinstance(title,str) or not isinstance(url,str): return None
    title=' '.join(title.split())[:220]
    try:
        p=urllib.parse.urlsplit(url)
        host=(p.hostname or '').lower()
        if p.scheme!='https' or not host or p.username or p.password: return None
        if domain and not (host==domain or host.endswith('.'+domain)): return None
    except ValueError: return None
    return {'title':title,'url':url[:500]} if title else None

def collect():
    sources={}; details={}
    for source,domain in [('weibo','weibo.com'),('bilibili-hot-search','bilibili.com'),('zhihu','zhihu.com')]:
        try:
            data=json.loads(load_public('https://newsnow.busiyi.world/api/s?'+urllib.parse.urlencode({'id':source,'latest':''})))
            if data.get('status') not in ('success','cache'): raise ValueError('API status')
            items=[normalize_item(x.get('title'),x.get('url') or x.get('mobileUrl'),domain) for x in data.get('items',[])[:60] if isinstance(x,dict)]
            sources[source]=[x for x in items if x]
            details[source]={'status':data['status'],'usable':len(sources[source])}
        except Exception as e: details[source]={'status':'unavailable','error':type(e).__name__}
    for market,lang,country,query in [('US','en-US','US','jewelry OR jewellery OR moissanite when:7d'),('DE','de','DE','Schmuck OR Labordiamanten when:7d')]:
        label='Google News '+market
        try:
            u='https://news.google.com/rss/search?'+urllib.parse.urlencode({'q':query,'hl':lang,'gl':country,'ceid':country+':'+lang.split('-')[0]})
            root=ET.fromstring(load_public(u))
            items=[normalize_item(x.findtext('title'),x.findtext('link'),'news.google.com') for x in root.findall('./channel/item')[:60]]
            sources[label]=[x for x in items if x]
            details[label]={'status':'ok','usable':len(sources[label])}
        except Exception as e: details[label]={'status':'unavailable','error':type(e).__name__}
    return sources,details

def main():
    report={}
    sources,details=collect()
    report['public_input_sources']=details
    report['public_input_scope']='Public headline snapshot, not search volumes or sales; no accounts or paid APIs.'
    try:
        report['preflight']=lab.preflight('sansan0/TrendRadar')
        s=report['preflight']['source_dependency_scan']['status']
        if report['preflight']['archived'] or s!='NO_KNOWN_FINDINGS':
            report['status']='BLOCKED_SECURITY'
            return finish(report,1)
        p={'image':'wantcat/trendradar:latest','entrypoint':'python','args':['-c','from trendradar import __version__; from trendradar.core.frequency import load_frequency_words,matches_word_groups; assert __version__'],'note':'Official image, vulnerability gate and offline import'}
        smoke=lab.image_smoke(p)
        report['image_probe']=smoke
        if smoke['status']!='PASS_LIMITED':
            report['status']=smoke['status']
            return finish(report,1)
        with tempfile.TemporaryDirectory(prefix='auto-lab-trend-') as folder:
            os.chmod(folder,0o755)
            Path(folder,'input.json').write_text(json.dumps({'fixture':FIXTURE,'sources':sources},ensure_ascii=False),encoding='utf-8')
            Path(folder,'keywords.txt').write_text(RULES,encoding='utf-8')
            raw=lab.docker_run(smoke['tested_artifact'],['-c',PROBE],entrypoint='python',mount=folder,seconds=90,stage='trendradar_functional_probe')
            results=[x[len('TREND_PROBE '):] for x in raw.splitlines() if x.startswith('TREND_PROBE ')]
            if len(results)!=1: raise ValueError('missing probe output')
            result=json.loads(results[0])
            assert result['fixture_passed']==len(FIXTURE) and result['ranking_test'] is True
            report['functional']=result
            report['status']='PASS_LIMITED' if any(sources.values()) else 'PASS_FIXTURE_ONLY'
    except Exception as e:
        report['status']='INCOMPLETE'
        report['error']=type(e).__name__
        if isinstance(e,lab.StageError): report.update(failed_stage=e.stage,exit_code=e.code,diagnostic=e.hint)
        return finish(report,1)
    return finish(report,0)

def finish(report,code):
    payload=json.dumps(report,ensure_ascii=True)
    print('TREND_RADAR_REPORT '+payload)
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:
            f.write('## TrendRadar — '+report['status']+'\n\n')
            f.write('\n'.join('    '+x for x in json.dumps(report,ensure_ascii=True,indent=2).splitlines())+'\n')
    return code


def module_only():
    """Only the human-reviewed, immutable, stdlib-only frequency module.
    Never install the TrendRadar distribution or use its blocked image.
    """
    import base64, hashlib
    report={'scope':'Reviewed source frequency.py only; no full TrendRadar image or dependencies.'}
    sources,details=collect()
    report['public_input_sources']=details
    try:
        pre=lab.preflight('sansan0/TrendRadar')
        report['preflight']=pre
        ref='a0bf3b4e759b1cc60b0605126548309b46d5700f'
        expected='7fe3a2c9793dccb09a8d813f5b1dbb0f5f5cd484'
        if pre['commit']!=ref or pre['archived'] or pre['source_dependency_scan']['status']!='NO_KNOWN_FINDINGS':
            report['status']='BLOCKED_SECURITY'
            return finish(report,1)
        blob=lab.request('https://api.github.com/repos/sansan0/TrendRadar/contents/trendradar/core/frequency.py?ref='+ref)
        source=base64.b64decode(blob['content'])
        git_hash=hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()
        if blob['sha']!=expected or git_hash!=expected: raise ValueError('reviewed blob mismatch')
        module_probe=r"""
import json,sys
from pathlib import Path
sys.path.insert(0,'/wheels')
from reviewed_frequency import load_frequency_words,matches_word_groups
data=json.loads(Path('/wheels/input.json').read_text())
groups,filters,global_filters=load_frequency_words('/wheels/keywords.txt')
def good(t): return matches_word_groups(t,groups,filters,global_filters)
assert all(good(t)==expected for t,expected in data['fixture'])
results={}
for name,items in data['sources'].items():
    selected=[item for item in items if good(item['title'])]
    results[name]={'total':len(items),'matched':len(selected),'examples':selected[:6]}
print('TREND_PROBE '+json.dumps({'fixture_passed':len(data['fixture']),'source_matches':results},ensure_ascii=True))
"""
        base=lab.image_pull('python:3.12-slim')
        report['base_image']=base
        report['reviewed_module_blob']=expected
        with tempfile.TemporaryDirectory(prefix='auto-lab-reviewed-') as folder:
            os.chmod(folder,0o755)
            Path(folder,'reviewed_frequency.py').write_bytes(source)
            Path(folder,'input.json').write_text(json.dumps({'fixture':FIXTURE,'sources':sources},ensure_ascii=False),encoding='utf-8')
            Path(folder,'keywords.txt').write_text(RULES,encoding='utf-8')
            raw=lab.docker_run(base,['-c',module_probe],entrypoint='python',mount=folder,seconds=60,stage='reviewed_module_offline')
            results=[x[len('TREND_PROBE '):] for x in raw.splitlines() if x.startswith('TREND_PROBE ')]
            if len(results)!=1: raise ValueError('probe output')
            report['functional']=json.loads(results[0])
            assert report['functional']['fixture_passed']==len(FIXTURE)
        report['status']='PASS_MODULE_ONLY' if any(sources.values()) else 'PASS_MODULE_FIXTURE_ONLY'
        return finish(report,0)
    except Exception as e:
        report['status']='INCOMPLETE'
        report['error']=type(e).__name__
        if isinstance(e,lab.StageError): report.update(failed_stage=e.stage,exit_code=e.code,diagnostic=e.hint)
        return finish(report,1)

if __name__=='__main__':
    import sys
    raise SystemExit(module_only() if sys.argv[1:]==['--reviewed-module-only'] else main())
