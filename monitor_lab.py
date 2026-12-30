"""Fail-closed isolated service probes; candidate images never get network access."""
import json, os, sys, tempfile, time, secrets
from pathlib import Path
from lab import preflight, image_pull, checked, command, StageError

PROJECTS={
 "changedetection":("dgtlmoon/changedetection.io","dgtlmoon/changedetection.io:latest",5000),
 "rsshub":("DIYgod/RSSHub","diygod/rsshub:latest",1200),
}

def scan(digest):
    scanner=image_pull("aquasec/trivy:0.77.0")
    with tempfile.TemporaryDirectory() as work:
        archive=Path(work)/"image.tar"
        checked(["docker","save","-o",str(archive),digest],120,stage="docker_save")
        archive.chmod(0o644)
        cache=Path(work)/"cache"; cache.mkdir()
        name="auto-lab-"+secrets.token_hex(8)
        try:
            output=checked(["docker","run","--rm","--name",name,"--network","bridge",
                "--cap-drop=ALL","--security-opt=no-new-privileges","--read-only","--pids-limit=256",
                "--memory=3g","--cpus=2","--user",f"{os.getuid()}:{os.getgid()}",
                "--tmpfs","/tmp:rw,nosuid,nodev,size=512m",
                "-v",str(archive)+":/image.tar:ro","-v",str(cache)+":/cache:rw",
                "--entrypoint","/usr/local/bin/trivy",scanner,"image","--input","/image.tar",
                "--cache-dir","/cache","--scanners","vuln","--severity","HIGH,CRITICAL",
                "--format","json","--timeout","4m","--quiet"],270,stage="image_scan")
            report=json.loads(output)
            if not isinstance(report.get("Results"),list) or not report["Results"]:
                raise StageError("image_scan",1,"INCOMPLETE_SCAN")
            vulns=[v for r in report["Results"] for v in (r.get("Vulnerabilities") or [])]
            return {"count":len(vulns),"ids":sorted({v["VulnerabilityID"] for v in vulns})[:30]}
        finally:
            command(["docker","rm","-f",name],15)

def probe(project,digest,port):
    name="auto-lab-"+secrets.token_hex(8)
    cmd=["docker","run","-d","--name",name,"--network","none","--cap-drop=ALL",
        "--security-opt=no-new-privileges","--pids-limit=256","--memory=2g","--cpus=2",
        "--read-only","--user","65532:65532","--tmpfs","/tmp:rw,nosuid,nodev,size=256m",
        "-e","HOME=/tmp","-e","PYTHONDONTWRITEBYTECODE=1"]
    if project=="changedetection":
        cmd+=["--tmpfs","/datastore:rw,nosuid,nodev,size=128m,mode=1777","-e","EXTRA_PACKAGES="]
        probe_command=["python","-c","import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:5000/',timeout=2); assert r.status==200"]
    else:
        cmd+=["-e","CACHE_TYPE=memory","-e","PORT=1200","-e","NODE_ENV=production"]
        probe_command=["node","-e","fetch('http://127.0.0.1:1200/healthz',{signal:AbortSignal.timeout(2000)}).then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
    try:
        checked(cmd+[digest],30,stage="container_start")
        deadline=time.monotonic()+65
        while time.monotonic()<deadline:
            rc,_,_=command(["docker","exec",name]+probe_command,5)
            if rc==0: return "LOOPBACK_HTTP_PASS"
            if checked(["docker","inspect","--format","{{.State.Running}}",name],5)!="true":
                raise StageError("container_start",1,"CONTAINER_EXITED")
            time.sleep(2)
        raise StageError("service_probe",124,"HEALTH_TIMEOUT")
    finally:
        command(["docker","rm","-f",name],15)

def main(project):
    repo,image,port=PROJECTS[project]
    report={"project":project,"repository":repo,"status":"NOT_RUN"}
    try:
        p=preflight(repo)
        report["source_scan"]=p["source_dependency_scan"]
        report["commit"]=p["commit"]
        if p["archived"] or p["fork"] or report["source_scan"]["status"]!="NO_KNOWN_FINDINGS":
            report["status"]="BLOCKED_SOURCE_GATE"
        else:
            digest=image_pull(image)
            report["image"]=digest
            report["image_scan"]=scan(digest)
            if report["image_scan"]["count"]:
                report["status"]="BLOCKED_HIGH_CRITICAL"
            else:
                report["status"]=probe(project,digest,port)
    except StageError as e:
        report.update(status="BLOCKED_OR_FAILED",stage=e.stage,reason=e.hint)
    except Exception as e:
        report.update(status="BLOCKED_OR_FAILED",reason=type(e).__name__)
    payload=json.dumps(report,ensure_ascii=True)
    print("SERVICE_REPORT "+payload)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as out:
            out.write("## Isolated service probe\n\n    "+payload+"\n")
    return 0 if report["status"]=="LOOPBACK_HTTP_PASS" else 1

if __name__=="__main__":
    raise SystemExit(main(sys.argv[1]))
