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
