"""Public repository preflight and deliberately limited offline smoke tests."""
import argparse, base64, json, os, re, secrets, subprocess, tempfile, time, urllib.request, urllib.parse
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
    with urllib.request.urlopen(req, timeout=20) as res:
        raw = res.read(limit+1)
    if len(raw)>limit: raise ValueError('API response too large')
    return json.loads(raw)

def osv(packages):
    packages = list(dict.fromkeys(packages))[:300]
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

def command(args, seconds=100):
    # Candidate output never enters Actions logs or workflow commands.
    with tempfile.TemporaryFile() as output:
        try:
            p=subprocess.run(args,stdout=output,stderr=subprocess.STDOUT,timeout=seconds,check=False)
            output.seek(0)
            capture=output.read(1_000_000).decode('utf-8','replace')
            return p.returncode,capture
        except subprocess.TimeoutExpired: return 124,''

def checked(args, seconds=100):
    code,output=command(args,seconds)
    if code: raise RuntimeError('command failed (exit '+str(code)+')')
    return output.strip()

def image_pull(image):
    checked(['docker','pull',image],180)
    digest=checked(['docker','image','inspect','--format','{{index .RepoDigests 0}}',image],15)
    if not re.fullmatch(r'[A-Za-z0-9._:/-]+@sha256:[a-f0-9]{64}',digest): raise ValueError('Missing image digest')
    return digest

def docker_run(image,args,*,network='none',mount=None,entrypoint=None,seconds=90,write_wheels=False):
    name='auto-lab-'+secrets.token_hex(8)
    cmd=['docker','run','--rm','--name',name,'--network',network,'--cap-drop=ALL',
         '--security-opt=no-new-privileges','--pids-limit=256','--memory=2g','--cpus=2',
         '--read-only','--tmpfs','/tmp:rw,exec,nosuid,nodev,size=1500m',
         '--user','65532:65532','-e','HOME=/tmp','-e','PYTHONDONTWRITEBYTECODE=1']
    if mount:
        cmd+=['--mount',f'type=bind,src={mount},dst=/wheels'+('' if write_wheels else ',readonly')]
    if entrypoint: cmd+=['--entrypoint',entrypoint]
    try: return checked(cmd+[image]+args,seconds)
    finally: command(['docker','rm','-f',name],15)

def python_smoke(p):
    package=p['package']
    if not NAME.fullmatch(package) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',p['module']): raise ValueError('Invalid adapter')
    metadata=request('https://pypi.org/pypi/'+package+'/json')
    version=metadata['info']['version']
    if not VERSION.fullmatch(version): raise ValueError('Invalid version')
    base=image_pull('python:3.12-slim')
    result={'tested_artifact':package+'=='+version,'base_image':base,'scope':p['note']}
    with tempfile.TemporaryDirectory(prefix='auto-lab-') as folder:
        os.chmod(folder,0o777)
        docker_run(base,['python','-m','pip','--isolated','download','--disable-pip-version-check',
                         '--index-url','https://pypi.org/simple','--only-binary=:all:','--dest','/wheels',package+'=='+version],
                   network='bridge',mount=folder,write_wheels=True,seconds=180)
        wheels=list(Path(folder).glob('*.whl'))
        pins=[]
        for wheel in wheels:
            name,ver,*_=wheel.name.split('-')
            if not NAME.fullmatch(name) or not VERSION.fullmatch(ver): raise ValueError('Unexpected wheel name')
            pins.append(('PyPI',name.replace('_','-'),ver))
        if not pins or len(pins)>300: raise ValueError('Missing or too many dependencies')
        result['distribution_dependency_scan']=osv(pins)
        if result['distribution_dependency_scan']['status']!='NO_KNOWN_FINDINGS':
            result['status']='BLOCKED_SECURITY'; return result
        script=('import subprocess,sys; subprocess.check_call([sys.executable,"-m","pip","--isolated","install",'
                '"--no-index","--find-links=/wheels","--only-binary=:all:","--target=/tmp/lab",'
                +repr(package+'=='+version)+']); sys.path.insert(0,"/tmp/lab"); import importlib; importlib.import_module('+repr(p['module'])+')')
        docker_run(base,['python','-c',script],mount=folder,seconds=150)
    result['status']='PASS_LIMITED'
    return result

def image_smoke(p):
    digest=image_pull(p['image'])
    result={'tested_artifact':digest,'scope':p['note']}
    # A separate scanner pulls the public image itself; never mounts Docker socket.
    scanner=image_pull('aquasec/trivy:0.66.0')
    raw=docker_run(scanner,['image','--image-src','remote','--cache-dir','/tmp/trivy','--scanners','vuln',
                            '--severity','HIGH,CRITICAL','--format','json','--quiet',digest],
                   network='bridge',entrypoint='/usr/local/bin/trivy',seconds=180)
    report=json.loads(raw)
    if 'Results' not in report: raise ValueError('Missing scanner results')
    vulns=[v for part in report['Results'] for v in (part.get('Vulnerabilities') or [])]
    result['image_scan']={'status':'FINDINGS' if vulns else 'NO_KNOWN_HIGH_CRITICAL','count':len(vulns),
                          'ids':[str(v.get('VulnerabilityID','')) for v in vulns[:50]]}
    if vulns: result['status']='BLOCKED_SECURITY'; return result
    docker_run(digest,p['args'],entrypoint=p['entrypoint'],seconds=60)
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
            else:
                report.update(python_smoke(p) if p['kind']=='python' else image_smoke(p))
    except Exception as e:
        report['status']='INCOMPLETE'
        # Exception messages from remote/untrusted data are not displayed.
        report['error']=type(e).__name__
        if isinstance(e,RuntimeError) and str(e).startswith('command failed (exit '): report['error']=str(e)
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
    print(json.dumps({'project':args.project,'status':report['status'],'elapsed_seconds':report['elapsed_seconds']}))
    return 0 if report['status'] in {'PASS_LIMITED','PREFLIGHT_ONLY'} else 1

if __name__=='__main__': raise SystemExit(main())
