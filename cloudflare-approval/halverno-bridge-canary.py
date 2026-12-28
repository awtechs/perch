#!/usr/bin/python3
"""Owner-approved, one-node Perch bridge canary: tested build, existing deploy receiver, rollback."""
import fcntl
import hashlib
import json
import os
import pathlib
import pwd
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import urllib.parse

COMMIT='d2b48a714d380fe4ff44f4a77ba3b8d882989e3b'
TAG='v0.4.0'
ROOT=pathlib.Path('/opt/perch')
PREVIOUS=ROOT/'releases/v0.3.0-82d71d8b3f92'
DEPLOY=pathlib.Path('/usr/local/libexec/perch-deploy')
BUILDER=pathlib.Path('/usr/local/libexec/perch-build')
DROP=pathlib.Path('/etc/systemd/system/perch.service.d/30-independent-approval.conf')
REQUESTER=pathlib.Path('/etc/perch-edge-agent/requester.env')
DEPLOY_SHA='90532a0c67f784bad4058db2d14e042fcdf2251aacb647148df15c0ea8f77b82'
BUILD_SHA='d8173c415682c714344dd66a894677966ebe09ce4f096cbe135ea01dd05269ba'
META=ROOT/'deployed.json'
OWNER_URL='https://perch-approvals.halverno.com/owner'
SAFE_ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'}
def require(ok, msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def run(*a,timeout=30,env=SAFE_ENV,stdin=None):
    return subprocess.run(a,check=True,timeout=timeout,env=env,stdin=stdin)
def health():
    c=pathlib.Path('/etc/perch-deploy.json')
    data=json.loads(c.read_text()) if c.exists() else {}
    url=data.get('health_url','http://127.0.0.1:8787/health')
    u=urllib.parse.urlparse(url)
    require(u.scheme=='http' and u.hostname in ('127.0.0.1','localhost') and u.path=='/health','Unexpected local health URL')
    headers={'Host':data['health_host']} if data.get('health_host') else {}
    with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=3) as r: return json.load(r)
def atomic(path,data,mode=0o644):
    fd,name=tempfile.mkstemp(prefix='.perch-edge-',dir=path.parent)
    tmp=pathlib.Path(name)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        tmp.chmod(mode); tmp.replace(path)
    finally: tmp.unlink(missing_ok=True)
def restore_link():
    link=ROOT/'.perch-edge-rollback'
    link.unlink(missing_ok=True);link.symlink_to(PREVIOUS);link.replace(ROOT/'current')
def source(dest):
    url='https://codeload.github.com/awtechs/perch/tar.gz/'+COMMIT
    with urllib.request.urlopen(url,timeout=15) as r, dest.open('wb') as out:
        require(urllib.parse.urlparse(r.url).hostname=='codeload.github.com','Unexpected source origin')
        total=0
        while chunk:=r.read(1024*1024):
            total+=len(chunk);require(total<=32*1024*1024,'Source exceeds limit');out.write(chunk)
def main():
    require(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='halverno-01','Wrong host or execution identity')
    require((ROOT/'current').resolve(strict=True)==PREVIOUS,'Previous release changed; refusing rollout')
    for p,digest in [(DEPLOY,DEPLOY_SHA),(BUILDER,BUILD_SHA)]:
        st=p.lstat();require(p.resolve()==p and st.st_uid==0 and not st.st_mode&0o022 and sha(p)==digest,'Trusted deployment helper changed: '+p.name)
    require(REQUESTER.is_file() and REQUESTER.lstat().st_uid==0 and not REQUESTER.lstat().st_mode&0o027,'Requester file mode unsafe')
    require(not DROP.exists() and not DROP.is_symlink(),'Independent approval drop-in already exists')
    require(META.is_file(),'Missing previous deployment metadata')
    before=health();require(before.get('status')=='ok' and before.get('version')=='0.3.0','Previous Perch release unhealthy')
    require(not (ROOT/'releases'/f'{TAG}-{COMMIT[:12]}').exists(),'Candidate already exists')
    prevmeta=META.read_bytes()
    account=pwd.getpwnam('perch-build')
    with (ROOT/'.updater.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require((ROOT/'current').resolve(strict=True)==PREVIOUS,'Release changed before lock')
        with tempfile.TemporaryDirectory(prefix='edge-canary-',dir='/var/lib/perch-build') as tmp:
            scratch=pathlib.Path(tmp);archive=scratch/'source.tar.gz';source(archive)
            extract=scratch/'source';extract.mkdir()
            with tarfile.open(archive,'r:gz') as t:
                members=t.getmembers();require(len(members)<=10000 and sum(m.size for m in members)<=128*1024*1024,'Unexpected source archive size')
                t.extractall(extract,members=members,filter='data')
            dirs=list(extract.iterdir());require(len(dirs)==1 and dirs[0].is_dir(),'Unexpected source layout')
            project=dirs[0]
            for p in [scratch,*scratch.rglob('*')]:os.chown(p,account.pw_uid,account.pw_gid,follow_symlinks=False)
            cmd=['systemd-run','--quiet','--wait','--collect','--pipe','--service-type=exec','--uid=perch-build','--working-directory='+str(project),
              '--property=RuntimeMaxSec=190','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ProtectProc=invisible',
              '--property=ReadWritePaths='+str(scratch),'--property=InaccessiblePaths=-/root -/etc/perch.env -/etc/perch-updater.env -/etc/perch-deploy -/etc/perch-edge-agent -/opt/perch -/opt/perch-edge-agent -/var/lib/perch -/var/lib/perch-edge-agent-root -/var/lib/perch-edge-agent-mike -/run/docker.sock',
              '--setenv=HOME='+str(scratch),'--setenv=CI=true','--setenv=PATH=/opt/halverno-node/bin:/usr/bin:/bin','--setenv=RELEASE_VERSION='+TAG[1:],'--setenv=RELEASE_COMMIT='+COMMIT,
              '/bin/bash',str(BUILDER)]
            run(*cmd,timeout=205)
            package=project/'perch.tar.gz';require(package.is_file(),'Missing candidate archive')
            digest=sha(package)
            # Freeze artifact in a private root-only directory before parsing or deployment.
            with tempfile.TemporaryDirectory(prefix='.edge-release-',dir=ROOT) as frozen:
                target=pathlib.Path(frozen)/'release.tar.gz'
                with package.open('rb') as a,target.open('xb') as b:shutil.copyfileobj(a,b)
                require(sha(target)==digest,'Candidate archive changed')
                DROP.parent.mkdir(mode=0o755,exist_ok=True)
                require(DROP.parent.resolve()==DROP.parent and DROP.parent.stat().st_uid==0 and not DROP.parent.stat().st_mode&0o022,'Unsafe service drop-in directory')
                atomic(DROP,b'[Service]\nEnvironmentFile=/etc/perch-edge-agent/requester.env\nNoNewPrivileges=yes\n')
                try:
                    run('systemctl','daemon-reload')
                    with target.open('rb') as data:run(str(DEPLOY),timeout=65,env={**SAFE_ENV,'SSH_ORIGINAL_COMMAND':f'deploy {TAG} {digest} {COMMIT}'},stdin=data)
                    result=health();require(result.get('status')=='ok' and result.get('version')==TAG[1:] and result.get('commit')==COMMIT and result.get('approval_mode')=='independent' and result.get('approval_url')==OWNER_URL,'Independent bridge health contract failed')
                    print(json.dumps({'status':'verified','version':TAG[1:],'commit':COMMIT,'approval_mode':'independent','sha256':digest}),flush=True)
                except BaseException:
                    DROP.unlink(missing_ok=True)
                    run('systemctl','daemon-reload')
                    run('systemctl','stop','perch')
                    restore_link();atomic(META,prevmeta)
                    run('systemctl','start','perch')
                    require(health().get('version')=='0.3.0','Rollback health failed')
                    print('Previous scoped Perch restored',flush=True)
                    raise
if __name__=='__main__':main()
