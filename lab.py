"""Public repository preflight and deliberately limited offline smoke tests."""
import argparse, base64, json, os, re, secrets, subprocess, tempfile, time, urllib.request, urllib.parse, urllib.error
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
PROJECTS = json.loads((ROOT/'projects.json').read_text())
REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}')
SHA = re.compile(r'[a-f0-9]{40}')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+!_-]{0,79}')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}')

def normalize(value):
    value = value.strip()
    if value.startswith('https://github.com/'):
        value = value[len('https://github.com/'):].rstrip('/')
    if value.endswith('.git'): value = value[:-4]
    if not REPO.fullmatch(value) or any(x in ('.','..') for x in value.split('/')):
        raise ValueError('Enter owner/repo or a public https://github.com/owner/repo URL')
    return value

def request(url, data=None, limit=6_000_000):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                headers={'User-Agent':'github-auto-lab/1.0','Accept':'application/json','Content-Type':'application/json'})
    label={'api.github.com':'github_api','pypi.org':'pypi_api','api.osv.dev':'osv_api'}.get(urllib.parse.urlparse(url).hostname,'public_api')
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=20) as res:
                raw = res.read(limit+1)
            break
        except urllib.error.HTTPError as error:
            status=error.code
            retry_after=error.headers.get('Retry-After','') if error.headers else ''
            short_retry=status==429 and retry_after.isdecimal() and int(retry_after)<=10
            if attempt==0 and (status in {502,503,504} or short_retry):
                time.sleep(max(1,int(retry_after)) if short_retry else 3)
                continue
            hint='HTTP_RATE_LIMIT' if status==429 or (status==403 and error.headers and error.headers.get('X-RateLimit-Remaining')=='0') else 'HTTP_'+str(status)
            raise StageError(label,status,hint) from None
        except (urllib.error.URLError,TimeoutError) as error:
            raise StageError(label,124 if isinstance(error,TimeoutError) else 1,'NETWORK_OR_TIMEOUT') from None
    if len(raw)>limit: raise StageError(label,125,'RESPONSE_LIMIT')
    return json.loads(raw)

def osv(packages):
    packages = list(dict.fromkeys(packages))
    if len(packages)>300: raise ValueError('Dependency scan limit exceeded')
    if not packages: return {'status':'NOT_SCANNED','packages':0}
    found=[]
    for offset in range(0,len(packages),50):
        chunk=packages[offset:offset+50]
        queries=[{'package':{'ecosystem':e,'name':n},'version':v} for e,n,v in chunk]
        results=request('https://api.osv.dev/v1/querybatch',{'queries':queries})['results']
        if len(results)!=len(chunk): raise ValueError('Incomplete OSV result')
        for (eco,name,version), result in zip(chunk,results):
            for vuln in result.get('vulns',[]):
                found.append({'ecosystem':eco,'name':name,'version':version,'id':vuln.get('id','unknown')})
    return {'status':'FINDINGS' if found else 'NO_KNOWN_FINDINGS','packages':len(packages),'findings':found[:100],'finding_count':len(found)}

def preflight(repo):
    repo=normalize(repo)
    api='https://api.github.com/repos/'+repo
    meta=request(api)
    if meta.get('private') or meta.get('visibility','public')!='public': raise ValueError('Public repositories only')
    branch=urllib.parse.quote(meta['default_branch'],safe='')
    commit=request(api+'/commits/'+branch)['sha']
    if not SHA.fullmatch(commit): raise ValueError('Unexpected commit format')
    entries=request(api+'/contents?ref='+commit)
    files={x['name']:x for x in entries if x.get('type')=='file'}
    manifests=[n for n in files if n in {'pyproject.toml','setup.py','setup.cfg','requirements.txt','uv.lock','poetry.lock','package.json','package-lock.json','pnpm-lock.yaml','yarn.lock','Dockerfile','docker-compose.yaml','docker-compose.yml','compose.yaml','go.mod','Cargo.toml'}]
    findings=[]; pins=[]; direct=[]
    for filename in ['requirements.txt','package.json','pyproject.toml']:
        if filename not in files: continue
        if not 0<files[filename].get('size',0)<=150_000: continue
        blob=request(api+'/contents/'+filename+'?ref='+commit)
        raw=base64.b64decode(blob['content']).decode('utf-8','replace')
        if filename=='requirements.txt':
            for line in raw.splitlines():
                match=re.fullmatch(r'([A-Za-z0-9_.-]+)==([A-Za-z0-9.+!_-]+)',line.strip())
                if match: pins.append(('PyPI',*match.groups()))
            if re.search(r'(?m)^\s*(-e\s|--extra-index-url|git\+|https?://)',raw): findings.append('External dependency references; manual review')
        elif filename=='package.json':
            package=json.loads(raw)
            for section in ('dependencies','devDependencies','optionalDependencies'):
                for name,version in package.get(section,{}).items():
                    direct.append(name)
                    if isinstance(version,str) and re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][\w.-]+)?',version): pins.append(('npm',name,version))
            if set(package.get('scripts',{})) & {'preinstall','install','postinstall','prepare'}: findings.append('Package lifecycle scripts present; not executed')
        else:
            import tomllib
            try:
                data=tomllib.loads(raw)
                for dep in data.get('project',{}).get('dependencies',[]):
                    match=re.match(r'([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*==\s*([A-Za-z0-9.+!_-]+)$',dep)
                    if match: pins.append(('PyPI',*match.groups()))
                if data.get('build-system'): findings.append('Python build backend present; source build not executed')
            except Exception: findings.append('TOML parse incomplete')
    try: scan=osv(pins)
    except Exception as e: scan={'status':'UNAVAILABLE','error':type(e).__name__}
    return {'repository':meta['full_name'],'commit':commit,'archived':bool(meta.get('archived')),
            'fork':bool(meta.get('fork')),'license':(meta.get('license') or {}).get('spdx_id','unknown'),
            'updated':meta.get('pushed_at'),'stars':meta.get('stargazers_count'),'manifests':sorted(manifests),
            'direct_npm_dependency_count':len(set(direct)), 'review_flags':findings,
            'source_dependency_scan':scan,'source_scan_scope':'Root manifests only; source is never executed; monorepo and unpinned deps not covered'}

class StageError(RuntimeError):
    def __init__(self, stage, code, hint):
        self.stage, self.code, self.hint = stage, code, hint
        super().__init__(stage)

def diagnostic(code, message):
    # Only fixed labels leave the runner; never print candidate output.
    m=message.lower()
    if code==124: return 'TIMEOUT'
    if code==137 or 'out of memory' in m: return 'RESOURCE_LIMIT'
    for needles, label in [
        (('too many requests','429','rate limit','toomanyrequests'), 'REGISTRY_RATE_LIMIT'),
        (('permission denied','read-only file system','operation not permitted'), 'FILESYSTEM_PERMISSION'),
        (('no space left','disk quota'), 'STORAGE_LIMIT'),
        (('no matching distribution','could not find a version','resolutionimpossible'), 'DEPENDENCY_RESOLUTION'),
        (('manifest unknown','not found','no such image'), 'ARTIFACT_NOT_FOUND'),
        (('certificate','tls handshake'), 'TLS_ERROR'),
        (('connection refused','i/o timeout','network is unreachable'), 'NETWORK_ERROR'),
    ]:
        if any(n in m for n in needles): return label
    return 'PROCESS_FAILED'

def command(args, seconds=100, limit=24_000_000):
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        try:
            proc=subprocess.run(args,stdout=output,stderr=errors,timeout=seconds,check=False)
            output.seek(0)
            errors.seek(0)
            raw=output.read(limit+1)
            err=errors.read(100_000).decode('utf-8','replace')
            if len(raw)>limit: return 125,'','OUTPUT_LIMIT'
            return proc.returncode,raw.decode('utf-8','replace'),diagnostic(proc.returncode,err+raw[:100_000].decode('utf-8','replace'))
        except subprocess.TimeoutExpired: return 124,'','TIMEOUT'

def checked(args, seconds=100, stage='command'):
    code,output,hint=command(args,seconds)
    if code: raise StageError(stage,code,hint)
    return output.strip()

def image_pull(image):
    checked(['docker','pull',image],180,stage='image_pull')
    digest=checked(['docker','image','inspect','--format','{{index .RepoDigests 0}}',image],15,stage='image_digest')
    if not re.fullmatch(r'[A-Za-z0-9._:/-]+@sha256:[a-f0-9]{64}',digest): raise ValueError('Missing image digest')
    return digest

def docker_run(image,args,*,network='none',mount=None,entrypoint=None,seconds=90,write_wheels=False,stage='container_probe',cache=None):
    name='auto-lab-'+secrets.token_hex(8)
    # Cache and downloads are created under the non-root runner UID so cleanup
    # cannot fail on private directories created by a different UID.
    user='65532:65532'
    if cache or write_wheels:
        if os.getuid()==0 or os.getgid()==0: raise StageError(stage,1,'NON_ROOT_RUNNER_REQUIRED')
        user=f'{os.getuid()}:{os.getgid()}'
    cmd=['docker','run','--rm','--name',name,'--network',network,'--cap-drop=ALL',
         '--security-opt=no-new-privileges','--pids-limit=256','--memory=2g','--cpus=2',
         '--read-only','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=1500m',
         '--user',user,'-e','HOME=/tmp','-e','PYTHONDONTWRITEBYTECODE=1']
    if mount:
        cmd+=['--mount',f'type=bind,src={mount},dst=/wheels'+('' if write_wheels else ',readonly')]
    if cache:
        cmd+=['--mount',f'type=bind,src={cache},dst=/scan-cache']
    if entrypoint: cmd+=['--entrypoint',entrypoint]
    try: return checked(cmd+[image]+args,seconds,stage=stage)
    finally: command(['docker','rm','-f',name],15)

FUNCTIONAL = {
    'trendspyg': """
from trendspyg import diff_trends, filter_changes
old=[{'keyword':'silver ring','volume_min':1000},{'keyword':'old pendant','volume_min':500}]
new=[{'keyword':'silver ring','volume_min':2500},{'keyword':'lab grown diamond','volume_min':3000}]
changes=diff_trends(old,new)
assert {(x['keyword'],x['event']) for x in changes}=={('silver ring','volume_up'),('lab grown diamond','new'),('old pendant','dropped')}
selected=filter_changes(changes, min_volume=2000, events=['new','volume_up'], keywords=['ring','diamond'])
assert len(selected)==2
assert diff_trends(new,new)==[]
""",
    'crawl4ai': """
from crawl4ai import JsonCssExtractionStrategy
schema={'name':'Jewelry','baseSelector':'div.item','fields':[{'name':'title','selector':'h2','type':'text'},{'name':'price','selector':'span','type':'text'}]}
strategy=JsonCssExtractionStrategy(schema)
data=strategy.extract('https://example.invalid/', '<div class="item"><h2>Silver ring</h2><span>29</span></div>')
assert len(data)==1 and data[0]['title']=='Silver ring' and data[0]['price']=='29'
""",
    'browser_use': """
from browser_use import Browser, Agent
assert callable(Browser) and callable(Agent)
""",
}

N8N_HEALTH = """
const {spawn}=require('node:child_process');
const child=spawn('n8n',['start'],{stdio:'ignore',env:{...process.env,N8N_USER_FOLDER:'/tmp/n8n',N8N_DIAGNOSTICS_ENABLED:'false',N8N_VERSION_NOTIFICATIONS_ENABLED:'false',N8N_TEMPLATES_ENABLED:'false',N8N_HOST:'127.0.0.1',N8N_LISTEN_ADDRESS:'127.0.0.1',N8N_PORT:'5678'}});
let failed=false; child.on('error',()=>{failed=true});
(async()=>{for(let i=0;i<60;i++){if(failed||child.exitCode!==null)break;try{const r=await fetch('http://127.0.0.1:5678/healthz',{signal:AbortSignal.timeout(1000)});if(r.ok){child.kill();process.exit(0)}}catch(e){} await new Promise(r=>setTimeout(r,1000));}child.kill();process.exit(1)})();
"""

def python_smoke(p):
    package=p['package']
    if not NAME.fullmatch(package) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',p['module']): raise ValueError('Invalid adapter')
    metadata=request('https://pypi.org/pypi/'+package+'/json')
    version=metadata['info']['version']
    if not VERSION.fullmatch(version): raise ValueError('Invalid version')
    base=image_pull('python:3.12-slim')
    result={'tested_artifact':package+'=='+version,'base_image':base,'scope':p['note']}
    with tempfile.TemporaryDirectory(prefix='auto-lab-') as folder:
        os.chmod(folder,0o755)
        docker_run(base,['python','-m','pip','--isolated','download','--disable-pip-version-check',
                         '--index-url','https://pypi.org/simple','--only-binary=:all:','--dest','/wheels',package+'=='+version],
                   network='bridge',mount=folder,write_wheels=True,seconds=180,stage='wheel_download')
        wheels=list(Path(folder).glob('*.whl'))
        pins=[]
        for wheel in wheels:
            name,ver,*_=wheel.name.split('-')
            if not NAME.fullmatch(name) or not VERSION.fullmatch(ver): raise ValueError('Unexpected wheel name')
            pins.append(('PyPI',name.replace('_','-'),ver))
        if not pins or len(pins)>300: raise ValueError('Missing or too many dependencies')
        result['distribution_dependency_scan']=osv(pins)
        if result['distribution_dependency_scan']['status']!='NO_KNOWN_FINDINGS':
            result['status']='BLOCKED_SECURITY'; result['blocked_at']='distribution_dependency_scan'; return result
        script=('import subprocess,sys; subprocess.check_call([sys.executable,"-m","pip","--isolated","install",'
                '"--no-index","--find-links=/wheels","--only-binary=:all:","--target=/tmp/lab",'
                +repr(package+'=='+version)+']); sys.path.insert(0,"/tmp/lab"); import importlib; importlib.import_module('+repr(p['module'])+')')
        docker_run(base,['python','-c',script+'\n'+FUNCTIONAL[p['module']]],mount=folder,seconds=150,stage='offline_functional_probe')
        result['probe_level']='FUNCTIONAL_FIXTURE' if p['module']!='browser_use' else 'PUBLIC_API_IMPORT'
    result['status']='PASS_LIMITED'
    return result

def image_smoke(p):
    digest=image_pull(p['image'])
    result={'tested_artifact':digest,'scope':p['note']}
    # A separate scanner pulls the public image itself; never mounts Docker socket.
    scanner=image_pull('aquasec/trivy:0.77.0')
    result['scanner_artifact']=scanner
    with tempfile.TemporaryDirectory(prefix='auto-lab-scan-') as cache:
        os.chmod(cache,0o700)
        raw=docker_run(scanner,['image','--image-src','remote','--cache-dir','/scan-cache','--scanners','vuln',
                                '--severity','HIGH,CRITICAL','--format','json','--quiet',digest],
                    network='bridge',entrypoint='/usr/local/bin/trivy',seconds=240,cache=cache,stage='image_vulnerability_scan')
    try:
        report=json.loads(raw)
        parts=report.get('Results')
        if not isinstance(parts,list) or not parts: raise ValueError('Missing scanner results')
        if any(not isinstance(part,dict) for part in parts): raise ValueError('Invalid scanner results')
    except (ValueError,TypeError):
        raise StageError('image_scan_parse',125,'INVALID_OR_EMPTY_REPORT')
    vulns=[v for part in parts for v in (part.get('Vulnerabilities') or [])]
    result['image_scan']={'status':'FINDINGS' if vulns else 'NO_KNOWN_HIGH_CRITICAL','count':len(vulns),
                          'ids':[str(v.get('VulnerabilityID','')) for v in vulns[:50]]}
    if vulns:
        result['status']='BLOCKED_SECURITY'; result['blocked_at']='image_vulnerability_scan'; return result
    docker_run(digest,p['args'],entrypoint=p['entrypoint'],seconds=60,stage='image_runtime')
    result['probe_level']='RUNTIME_ONLY'
    if p['entrypoint']=='n8n':
        docker_run(digest,['-e',N8N_HEALTH],entrypoint='node',seconds=100,stage='n8n_loopback_health')
        result['probe_level']='LOCAL_HEALTH_ENDPOINT'
    result['status']='PASS_LIMITED'
    return result

def analyze(project, repo=None, mode='preflight'):
    p=PROJECTS.get(project)
    if project=='custom':
        repo=normalize(repo or '')
        if mode!='preflight': raise ValueError('Custom projects require a reviewed adapter; preflight only')
    elif p: repo=p['repo']
    else: raise ValueError('Unknown project')
    report={'project':project,'timestamp':datetime.now(timezone.utc).isoformat(),'status':'PREFLIGHT_ONLY'}
    start=time.monotonic()
    try:
        report['preflight']=preflight(repo)
        if mode=='smoke':
            if report['preflight']['archived'] or report['preflight']['source_dependency_scan']['status'] in {'FINDINGS','UNAVAILABLE'}:
                report['status']='BLOCKED_SECURITY'
                report['blocked_at']='archived_repository' if report['preflight']['archived'] else 'source_dependency_scan'
            else:
                report.update(python_smoke(p) if p['kind']=='python' else image_smoke(p))
    except Exception as e:
        report['status']='INCOMPLETE'
        # Exception messages from remote/untrusted data are not displayed.
        report['error']=type(e).__name__
        if isinstance(e,StageError): report.update(failed_stage=e.stage,exit_code=e.code,diagnostic=e.hint)
    report['elapsed_seconds']=round(time.monotonic()-start)
    return report

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('project',choices=[*PROJECTS,'custom'])
    parser.add_argument('--repo')
    parser.add_argument('--mode',choices=['preflight','smoke'],default='preflight')
    args=parser.parse_args()
    report=analyze(args.project,args.repo,args.mode)
    payload=json.dumps(report,indent=2,ensure_ascii=True)
    # No raw untrusted Markdown or log commands. JSON in an indented code block.
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:
            f.write('## '+args.project+' — '+report['status']+'\n\n')
            f.write('\n'.join('    '+line for line in payload.splitlines())+'\n')
    # JSON string contains escaped control characters, so cannot form a workflow command.
    print('AUTO_LAB_REPORT '+json.dumps(report,ensure_ascii=True,separators=(',',':')))
    return 0 if report['status'] in {'PASS_LIMITED','PREFLIGHT_ONLY'} else 1

if __name__=='__main__': raise SystemExit(main())
