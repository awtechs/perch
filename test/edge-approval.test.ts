import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EdgeApproval } from '../src/edge-approval.js';
import { configuration } from '../src/config.js';

test('independent bridge defaults only to operator, binds client and request key, maps statuses and never follows redirects',async()=>{
 const target={id:'node-op',node:'one',mode:'operator',uid:1000,label:'One operator'} as const;
 const root={id:'node-root',node:'one',mode:'root',uid:0,label:'One root'} as const;
 const origin='https://approval.example.test',token='x'.repeat(43);
 const id='4acc44b3-ef29-45a0-b66a-1be565d406ab';
 const calls:Array<{url:string;body:Record<string,unknown>}>=[];
 const fake:typeof fetch=async(input,init)=>{
  assert.equal(init?.redirect,'error');
  assert.equal(new Headers(init?.headers).get('Authorization'),'Bearer '+token);
  const url=String(input),body=init?.body?JSON.parse(String(init.body)):{};
  calls.push({url,body});
  if(url.endsWith('/targets'))return Response.json({targets:[target,root]});
  return Response.json({id,status:url.endsWith('/execute')?'ready':'pending',target,created_at:1,expires_at:2,output:null,exit_code:null});
 };
 const bridge=new EdgeApproval(origin,token,target.id,fake);
 const job=await bridge.request('client-one',undefined,'true','/tmp',10,'idem');
 assert.equal(job.approval_url,origin+'/owner');assert.equal(calls.at(-1)?.body.target_id,target.id);
 const request=calls.at(-1)!.body;
 assert.match(String(request.client),/^[a-f0-9]{64}$/);assert.match(String(request.request_key),/^[a-f0-9]{64}$/);
 assert.equal(await bridge.execute('client-one',id).then(j=>j.status),'running');
 assert.equal(calls.at(-1)?.body.client,request.client);
 await bridge.get('client-two',id);
 assert.notEqual(new URL(calls.at(-1)!.url).searchParams.get('client'),request.client);
 const wrong=new EdgeApproval(origin,token,root.id,fake);
 await assert.rejects(wrong.request('client-one',undefined,'true','/tmp',10),/explicitly configured/);
 await wrong.request('client-one',root.id,'true','/tmp',10);
 assert.equal(calls.at(-1)?.body.target_id,root.id);
 const unavailable=new EdgeApproval(origin,token,target.id,async()=>new Response('unavailable',{status:503}));
 await assert.rejects(unavailable.request('client-one',undefined,'true','/tmp',10),/unavailable/);
});

test('partial, insecure or conflicting approval authority configuration fails closed',()=>{
 const base={ADMIN_PASSWORD:'x'.repeat(32)};
 assert.throws(()=>configuration({...base,EDGE_APPROVAL_ORIGIN:'https://approval.example.test'}));
 assert.throws(()=>configuration({...base,EDGE_APPROVAL_ORIGIN:'http://approval.example.test',EDGE_REQUESTER_TOKEN:'x'.repeat(43),EDGE_DEFAULT_TARGET:'one'}));
 assert.throws(()=>configuration({...base,EDGE_APPROVAL_ORIGIN:'https://approval.example.test',EDGE_REQUESTER_TOKEN:'x'.repeat(43),EDGE_DEFAULT_TARGET:'one',REMOTE_TARGETS_FILE:'/some/file'}));
 assert.equal(configuration(base).EDGE_APPROVAL_ORIGIN,'');
});

test('HTTP bridge advertises exact authority and does not permit local approval in independent mode',async()=>{
 const {application}=await import('../src/http/app.js');
 const {Store}=await import('../src/store.js');
 const {Runner}=await import('../src/runner.js');
 const {Vault}=await import('../src/auth/vault.js');
 const {OAuthProvider}=await import('../src/auth/oauth.js');
 const {mkdtempSync,rmSync}=await import('node:fs');
 const {tmpdir}=await import('node:os');
 const {join}=await import('node:path');
 const dir=mkdtempSync(join(tmpdir(),'perch-edge-bridge-'));
 const store=new Store(':memory:');
 const url='http://127.0.0.1:18792',approval='https://approval.example.test';
 const config=configuration({ADMIN_PASSWORD:'x'.repeat(32),DATA_DIR:dir,PUBLIC_URL:url,EDGE_APPROVAL_ORIGIN:approval,EDGE_REQUESTER_TOKEN:'x'.repeat(43),EDGE_DEFAULT_TARGET:'node-op'});
 const oauth=new OAuthProvider(store,new URL(url),new Vault(join(dir,'oauth.key')));
 const server=application(store,new Runner(store,1),oauth,config,'0.4.0','test').listen(18792,'127.0.0.1');
 try{
  await new Promise<void>((resolve,reject)=>{server.once('listening',resolve);server.once('error',reject);});
  const res=await fetch(url+'/health');assert.equal(res.status,200);assert.deepEqual(await res.json(),{status:'ok',version:'0.4.0',commit:'test',approval_mode:'independent',approval_url:approval+'/owner'});
  const unauth=await fetch(url+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});assert.equal(unauth.status,401);
  store.registerClient('legacy','Legacy client','a-token');
  const old=store.request('legacy','id -u','/tmp',10);
  const form=await fetch(url+'/login');const csrf=(await form.text()).match(/name="csrf" value="([a-f0-9]+)"/)![1]!;
  const login=await fetch(url+'/login',{method:'POST',headers:{Cookie:form.headers.get('set-cookie')!.split(';')[0]!},body:new URLSearchParams({password:'x'.repeat(32),csrf,next:'/approvals'}),redirect:'manual'});
  assert.equal(login.status,303);
  const cookie=login.headers.get('set-cookie')!.split(';')[0]!;
  const owner=await fetch(url+'/approvals',{headers:{Cookie:cookie},redirect:'manual'});assert.equal(owner.status,303);assert.equal(owner.headers.get('location'),approval+'/owner');
  assert.equal(store.get(old.id).status,'pending');
 }finally{await new Promise<void>(resolve=>server.close(()=>resolve()));store.db.close();rmSync(dir,{recursive:true,force:true});}
});
