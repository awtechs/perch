import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { Targets, LOCAL_TARGET, remoteDirectory } from '../src/targets.js';
import { Store } from '../src/store.js';
import { Runner } from '../src/runner.js';
import { dashboard } from '../src/http/dashboard.js';

function fixture() {
  const dir=mkdtempSync(join(tmpdir(),'perch-targets-'));
  const identityFile=join(dir,'key'),knownHostsFile=join(dir,'known_hosts');
  writeFileSync(identityFile,'test-key-not-a-real-key',{mode:0o600});
  writeFileSync(knownHostsFile,'test-pinned-host-key');
  const base={host:'vps.example.test',port:22,identityFile,knownHostsFile};
  const entries=[{...base,id:'node-operator',mode:'operator',user:'operator',uid:process.getuid!()||1000},{...base,id:'node-root',mode:'root',user:'root',uid:0}];
  const targets=new Targets(entries);
  const store=new Store(':memory:');store.registerClient('a','Client A','a-token');store.registerClient('b','Client B','b-token');
  return {dir,entries,targets,store,cleanup(){store.db.close();rmSync(dir,{recursive:true,force:true});}};
}
test('broker excludes local execution and rejects unknown targets and identities',()=>{
  const f=fixture();try {
    assert.throws(()=>f.targets.get('local'),/unavailable/);
    assert.throws(()=>f.targets.get('unconfigured'),/unavailable/);
    assert.deepEqual(f.targets.list().map(t=>[t.id,t.mode]),[['node-operator','operator'],['node-root','root']]);
    assert.throws(()=>new Targets([{...f.entries[0],user:'root',uid:0}]));
    assert.throws(()=>new Targets([{...f.entries[1],uid:1000}]));
    assert.throws(()=>new Targets([...f.entries,f.entries[0]]),/Duplicate/);
    assert.throws(()=>new Targets([{...f.entries[0],host:'-oProxyCommand=bad'}]));
    const empty=join(f.dir,'empty.json');writeFileSync(empty,'[]');assert.throws(()=>Targets.fromFile(empty));
    for(const cwd of ['../tmp','/tmp/../etc','/tmp//bad','/tmp/','/tmp\n']) assert.throws(()=>remoteDirectory(cwd));
  } finally {f.cleanup();}
});
test('root requires fresh owner proof, never uses saved rules, and is bound to client and target',()=>{
  const f=fixture();try {
    const local=f.store.request('a','true','/tmp',10);f.store.decide(local.id,'always');
    const root=f.targets.get('node-root'),operator=f.targets.get('node-operator');
    const job=f.store.request('a','true','/tmp',10,'request-1',root);
    assert.equal(job.status,'pending');
    assert.throws(()=>f.store.request('a','true','/tmp',10,'request-1',operator),/another command/);
    assert.throws(()=>f.store.decide(job.id,'once'),/fresh owner/);
    assert.throws(()=>f.store.decide(job.id,'always',true),/individual approval/);
    assert.throws(()=>f.store.claim(job.id,'b'),/not found/);
    f.store.decide(job.id,'once',true);
    assert.equal(f.store.history(job.id).at(-1)?.event,'root_approved_with_fresh_auth');
    f.store.claim(job.id,'a');
    assert.throws(()=>f.store.claim(job.id,'a'),/running/);
    const next=f.store.request('a','true','/tmp',10,undefined,root);
    assert.equal(next.status,'pending');
    f.store.decide(next.id,'once',true);f.store.revokeRootApprovals();
    assert.equal(f.store.get(next.id).status,'denied');
    const op=f.store.request('a','true','/tmp',10,undefined,operator);
    assert.throws(()=>f.store.decide(op.id,'always'),/individual approval/);
    const page=dashboard(f.store,'csrf','pending','test');
    assert.match(page,/operator@vps.example.test:22/);
    assert.doesNotMatch(page,/Always allow this command/);
  } finally {f.cleanup();}
});
test('broker rejects legacy local approvals and changed credential pin before execution',()=>{
  const f=fixture();try {
    const runner=new Runner(f.store,1,f.targets);
    const old=f.store.request('a','true','/tmp',10,undefined,LOCAL_TARGET);f.store.decide(old.id,'once');
    assert.throws(()=>runner.start(old.id,'a'),/unavailable/);
    assert.equal(f.store.get(old.id).status,'failed');
    const target=f.targets.get('node-operator');const job=f.store.request('a','true','/tmp',10,undefined,target);f.store.decide(job.id,'once');
    writeFileSync(f.entries[0].knownHostsFile,'changed');
    assert.throws(()=>runner.start(job.id,'a'),/unavailable or changed/);
    assert.equal(f.store.get(job.id).status,'failed');
  } finally {f.cleanup();}
});
test('SSH launch binds pinned identity, exact script, uid, directory and timeout without interpolation',()=>{
  const f=fixture();try {
    const target=f.targets.get('node-operator');
    const command="printf '%s' 'literal $(echo injected); quote'";
    const launch=f.targets.command(target,'/tmp',command,10);
    assert.equal(launch.file,'/usr/bin/ssh');
    for (const arg of ['StrictHostKeyChecking=yes','IdentitiesOnly=yes','IdentityAgent=none','ClearAllForwardings=yes','ForwardAgent=no','operator@vps.example.test']) assert.ok(launch.args.includes(arg));
    assert.ok(launch.args.includes('UserKnownHostsFile='+f.entries[0].knownHostsFile));
    // Exercise the exact remote-shell argument locally under the current unprivileged test UID.
    if(process.getuid!()!==0) {
      const result=spawnSync('/bin/bash',['-c',launch.args.at(-1)!],{encoding:'utf8'});
      assert.equal(result.status,0,result.stderr);assert.equal(result.stdout,'literal $(echo injected); quote');
    }
    assert.throws(()=>f.targets.command({...target,fingerprint:'changed'},'/tmp',command,10),/changed/);
  } finally {f.cleanup();}
});

test('HTTP root approval requires enrolled MFA and fresh proof; owner can revoke without executing',async()=>{
  const {application}=await import('../src/http/app.js');
  const {configuration}=await import('../src/config.js');
  const {Vault}=await import('../src/auth/vault.js');
  const {OAuthProvider}=await import('../src/auth/oauth.js');
  const {authenticator}=await import('../src/auth/security.js');
  const {randomBytes}=await import('node:crypto');
  const f=fixture();
  const pass=randomBytes(32).toString('hex');
  const url='http://127.0.0.1:18791';
  const config=configuration({ADMIN_PASSWORD:pass,DATA_DIR:f.dir,PUBLIC_URL:url});
  const oauth=new OAuthProvider(f.store,new URL(url),new Vault(join(f.dir,'oauth.key')));
  const server=application(f.store,new Runner(f.store,1,f.targets),oauth,config,'test','test').listen(18791,'127.0.0.1');
  try {
    await new Promise<void>((resolve,reject)=>{server.once('listening',resolve);server.once('error',reject);});
    let cookie='',csrf='';
    async function send(path:string,body?:Record<string,string>,status=200) {
      const response=await fetch(url+path,{redirect:'manual',headers:{Cookie:cookie},method:body?'POST':'GET',body:body?new URLSearchParams({csrf,...body}):undefined});
      const html=await response.text();assert.equal(response.status,status,path);
      cookie=response.headers.get('set-cookie')?.split(';')[0]??cookie;
      csrf=html.match(/name="csrf" value="([a-f0-9]+)"/)?.[1]??csrf;
      return html;
    }
    const first=f.store.request('a','id -u','/tmp',20,undefined,f.targets.get('node-root'));
    await send('/login');await send('/login',{password:pass},303);
    const html=await send('/approvals');assert.match(html,/root@vps.example.test:22/);assert.doesNotMatch(html,/Always allow this command/);
    await send('/approvals/'+first.id,{decision:'once',password:pass},403);
    assert.equal(f.store.get(first.id).status,'pending');
    await send('/security');
    const setup=await send('/security/setup',{password:pass});
    const secret=setup.match(/<pre>([A-Z2-7]+)<\/pre>/)![1];
    const saved=await send('/security/confirm',{otp:authenticator(secret,'localhost').generate()});
    const backups=saved.match(/[a-f0-9]{24}/g)!;assert.ok(backups.length);
    await send('/approvals');
    await send('/approvals/'+first.id,{decision:'once'},401);
    await send('/approvals/'+first.id,{decision:'once',password:pass,otp:backups[0]},303);
    assert.equal(f.store.get(first.id).status,'approved');
    await send('/approvals/'+first.id,{decision:'deny'},303);
    assert.equal(f.store.get(first.id).status,'denied');
    const second=f.store.request('a','id -u','/tmp',20,undefined,f.targets.get('node-root'));
    await send('/approvals/'+second.id,{decision:'once',password:pass,otp:backups[0]},401);
    assert.equal(f.store.get(second.id).status,'pending');
    await send('/approvals/'+second.id,{decision:'always'},409);
    await send('/approvals/'+second.id,{decision:'deny'},303);
    assert.equal(f.store.get(second.id).status,'denied');
  } finally {server.close();server.closeAllConnections();f.cleanup();}
});
