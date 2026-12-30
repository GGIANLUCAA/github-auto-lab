"""OSV audit of exact pins retrieved from named upstream commits; no code execution."""
import json,os,lab
from pathlib import Path
sources=json.loads(Path('social-bot-pins.json').read_text())
for src in sources:
    report={k:v for k,v in src.items() if k!='packages'}
    report['scope']='Exact pins only; no runtime or live social action'
    try:report['scan']=lab.osv([tuple(x) for x in src['packages']])
    except Exception as e:report['scan']={'status':'UNAVAILABLE','error':type(e).__name__}
    print('BOT_PIN_REPORT '+json.dumps(report,ensure_ascii=True))
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('    '+json.dumps(report,ensure_ascii=True)+'\n')
