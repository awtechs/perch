// Optional separate runtime check: install a pinned Miniflare test runtime outside the production dependency tree.
const {Miniflare,convertV4MiniflareOptions}=await import(process.env.PERCH_MINIFLARE_MODULE??'miniflare');
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const workspace=process.argv[2]??process.cwd();
const {sha256,verifyTicket}=await import(pathToFileURL(join(workspace,'cloudflare-approval/protocol.mjs')).href);
const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=await crypto.subtle.exportKey('jwk',key.privateKey),publicKey=await crypto.subtle.exportKey('jwk',key.publicKey);
const reqToken=randomBytes(32).toString('base64url'),agentToken=randomBytes(32).toString('base64url');
const target={id:'test-op',node:'test-node',mode:'operator',uid:1000,label:'Test operator'},origin='https://approval.example.test';
const mf=new Miniflare(convertV4MiniflareOptions({modulesRoot:join(workspace,'cloudflare-approval'),modules:['worker.mjs','protocol.mjs','access.mjs','factor.mjs','csrf.mjs'].map(f=>({type:'ESModule',path:join(workspace,'cloudflare-approval',f),contents:readFileSync(join(workspace,'cloudflare-approval',f),'utf8')})),compatibilityDate:'2026-12-17',d1Databases:{DB:'perch-test'},bindings:{
 APPROVAL_ORIGIN:origin,TARGETS_JSON:JSON.stringify([target]),REQUESTER_TOKEN_HASH:await sha256(reqToken),AGENT_TOKEN_HASHES_JSON:JSON.stringify({[target.id]:await sha256(agentToken)}),SIGNING_PRIVATE_JWK:JSON.stringify(privateKey),
}}));
try{
 const db=await mf.getD1Database('DB');
 for(const statement of readFileSync(join(workspace,'cloudflare-approval/schema.sql'),'utf8').split(';').map(x=>x.trim()).filter(Boolean))await db.prepare(statement).run();
 const req=(path,token,body)=>mf.dispatchFetch(origin+path,{method:body?'POST':'GET',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
 assert.equal((await req('/owner',reqToken)).status,403);
 assert.equal((await req('/api/targets',agentToken)).status,401);
 assert.equal((await req('/api/targets',reqToken)).status,200);
 const p=await req('/api/requests',reqToken,{target_id:target.id,client:'test-client',request_key:'test-request',command:'printf proof',cwd:'/tmp',timeout:10});
 assert.equal(p.status,201);const job=await p.json();
 assert.equal((await (await req('/api/agents/test-op/claim',agentToken,{})).json()).ticket,null);
 // Seed local disposable D1 as an approved row to exercise actual runtime atomic claim.
 // Owner Access and MFA routes are covered by the separate signed JWT tests.
 await db.prepare("UPDATE approvals SET state='approved',approved_at=? WHERE id=?").bind(Date.now(),job.id).run();
 assert.equal((await (await req('/api/agents/test-op/claim',agentToken,{})).json()).ticket,null);
 assert.equal((await (await req('/api/requests/'+job.id+'/execute',reqToken,{client:'test-client'})).json()).status,'ready');
 const claims=await Promise.all([req('/api/agents/test-op/claim',agentToken,{}),req('/api/agents/test-op/claim',agentToken,{})]);
 const tickets=(await Promise.all(claims.map(r=>r.json()))).map(r=>r.ticket).filter(Boolean);
 assert.equal(tickets.length,1);assert.equal((await verifyTicket(tickets[0],publicKey,target)).id,job.id);
 assert.equal((await req('/api/agents/test-op/result',agentToken,{id:job.id,status:'succeeded',exit_code:0,output:'proof'})).status,200);
 // Check actual D1 session association, transactional writes, exact binding,
 // and live claim after revoke (fixture-only session creation).
 const anchor=await (await req('/api/requests',reqToken,{target_id:target.id,client:'test-client',request_key:'trust-anchor',command:'printf trusted',cwd:'/tmp',timeout:10})).json();
 const grant=crypto.randomUUID(),now=Date.now(),ends=now+60000,jsonTarget=JSON.stringify(target);
 const batch=await db.batch([db.prepare("INSERT INTO trusted_sessions(id,grant_request_id,client,target_id,target_json,owner_sub,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?) RETURNING id").bind(grant,anchor.id,'test-client',target.id,jsonTarget,'fixture-owner',now,ends),db.prepare("UPDATE approvals SET state='approved',approved_at=?,owner_sub='fixture-owner',trust_session_id=?,expires_at=MIN(expires_at,?) WHERE id=? RETURNING id").bind(now,grant,ends,anchor.id)]);
 assert.equal(batch[0].results.length,1);assert.equal(batch[1].results.length,1);
 const next=await (await req('/api/requests',reqToken,{target_id:target.id,client:'test-client',request_key:'trusted-next',command:'printf next',cwd:'/tmp',timeout:10})).json();assert.equal(next.status,'approved');assert.equal(next.expires_at,ends);
 const other=await (await req('/api/requests',reqToken,{target_id:target.id,client:'other-client',request_key:'trusted-next',command:'printf next',cwd:'/tmp',timeout:10})).json();assert.equal(other.status,'pending');
 assert.equal((await (await req('/api/requests/'+next.id+'/execute',reqToken,{client:'test-client'})).json()).status,'ready');
 await db.prepare('UPDATE trusted_sessions SET revoked_at=? WHERE id=?').bind(Date.now(),grant).run();
 assert.equal((await (await req('/api/agents/test-op/claim',agentToken,{})).json()).ticket,null);
 assert.equal((await (await req('/api/requests/'+next.id+'?client=test-client',reqToken)).json()).status,'denied');
 console.log('Cloudflare workerd + actual local D1: unapproved denial, pairwise role isolation, atomic claim, signed ticket, and result passed');
}finally{await mf.dispose();}
