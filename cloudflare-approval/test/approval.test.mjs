import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync,readFileSync,rmSync,realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import {join} from 'node:path';
import { createHmac, randomBytes } from 'node:crypto';
import {handle} from '../worker.mjs';
import {b64,bytes,sha256,verifyTicket,signTicket} from '../protocol.mjs';
import {executeTicket} from '../agent.mjs';
import {ownerForms} from '../csrf.mjs';

// D1's prepared/bound statement surface, backed by actual SQLite with the exact
// production schema. No production Cloudflare, SSH, or root execution involved.
function dbFixture(){
 const db=new DatabaseSync(':memory:');db.exec(readFileSync(new URL('../schema.sql',import.meta.url),'utf8'));
 const D1={async batch(statements){db.exec('BEGIN IMMEDIATE');try{const result=[];for(const statement of statements)result.push(await statement.all());db.exec('COMMIT');return result;}catch(err){db.exec('ROLLBACK');throw err;}},prepare(sql){return {bind(...args){const statement=db.prepare(sql);return {
  async first(){return statement.get(...args)??null;},async all(){return {results:statement.all(...args)};},async run(){return statement.run(...args);}
 };}};}};
 return {db,D1};
}
const origin='https://approvals.example.test',issuer='https://perch-test.cloudflareaccess.com',audience='test-access-app',ownerSub='owner-sub',ownerEmail='owner@example.test';
const now=Date.now();
const rootSecret='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
function otp(at,secret=rootSecret){
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let n=0,bits=0;const out=[];
 for(const c of secret){n=(n<<5)|alphabet.indexOf(c);bits+=5;if(bits>=8){bits-=8;out.push((n>>bits)&255);}}
 const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(at/30000)));
 const mac=createHmac('sha1',Buffer.from(out)).update(counter).digest(),offset=mac.at(-1)&15;
 return String((mac.readUInt32BE(offset)&0x7fffffff)%1000000).padStart(6,'0');
}
async function fixture(){
 const {db,D1}=dbFixture();
 const access=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',access.publicKey);jwk.kid='test-key';
 const signer=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const privateKey=await crypto.subtle.exportKey('jwk',signer.privateKey),publicKey=await crypto.subtle.exportKey('jwk',signer.publicKey);
 const token=randomBytes(32).toString('base64url'),opToken=randomBytes(32).toString('base64url'),rootToken=randomBytes(32).toString('base64url');
 const operator={id:'node-op',node:'node-one',mode:'operator',uid:process.getuid()||1000,label:'Deployment on node one'};
 const root={id:'node-root',node:'node-one',mode:'root',uid:0,label:'Root on node one'};
 const env={DB:D1,APPROVAL_ORIGIN:origin,ACCESS_ISSUER:issuer,ACCESS_AUDIENCE:audience,OWNER_SUB:ownerSub,OWNER_EMAIL:ownerEmail,ROOT_TOTP_SECRET:rootSecret,MFA_ENCRYPTION_KEY:randomBytes(32).toString('base64url'),
  TARGETS_JSON:JSON.stringify([operator,root]),REQUESTER_TOKEN_HASH:await sha256(token),AGENT_TOKEN_HASHES_JSON:JSON.stringify({[operator.id]:await sha256(opToken),[root.id]:await sha256(rootToken)}),SIGNING_PRIVATE_JWK:JSON.stringify(privateKey)};
 let time=now;
 const deps={now:()=>time,fetch:async url=>{assert.equal(url,issuer+'/cdn-cgi/access/certs');return Response.json({keys:[jwk]});}};
 async function jwt(overrides={}){
  const header=b64(bytes(JSON.stringify({alg:'RS256',kid:jwk.kid}))),data=b64(bytes(JSON.stringify({iss:issuer,type:'app',aud:[audience],exp:Math.floor(time/1000)+300,iat:Math.floor(time/1000),sub:ownerSub,email:ownerEmail,...overrides})));
  const signature=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',access.privateKey,bytes(header+'.'+data));
  return header+'.'+data+'.'+b64(signature);
 }
 async function req(path,{auth,body,form,jwtToken,method=body||form?'POST':'GET',source=origin,fetchSite}={}){
  const headers=new Headers();if(auth)headers.set('Authorization','Bearer '+auth);if(jwtToken)headers.set('Cf-Access-Jwt-Assertion',jwtToken);
  if(form){if(source!==null)headers.set('Origin',source);if(fetchSite)headers.set('Sec-Fetch-Site',fetchSite);headers.set('Content-Type','application/x-www-form-urlencoded');}
  if(body)headers.set('Content-Type','application/json');
  return handle(new Request(origin+path,{method,headers,body:body?JSON.stringify(body):form?new URLSearchParams(form):undefined}),env,deps);
 }
 async function submit(target=operator,request_key='request-one',client='client-a',command='printf ok'){
  const res=await req('/api/requests',{auth:token,body:{target_id:target.id,client,request_key,command,cwd:realpathSync('/tmp'),timeout:10}});return [res.status,await res.json()];
 }
 async function formToken(path,id='',token,at=time){
  const jwtToken=token??await jwt();
  const forms=await ownerForms(new Request(origin+'/owner',{headers:{'Cf-Access-Jwt-Assertion':jwtToken}}),env,{sub:ownerSub},at);
  return {jwtToken,csrf:await forms.issue(path,id)};
 }
 async function formPost(path,values={},extra={}){
  const {jwtToken,csrf}=await formToken(path,values.id??'');
  return req(path,{jwtToken,form:{csrf,...values},...extra});
 }
 async function decide(id,decision,code,extra={}){return formPost('/owner/decide',{id,decision,...(code?{otp:code}:{})},extra);}
 const execute=(id,client='client-a')=>req('/api/requests/'+id+'/execute',{auth:token,body:{client}});
 const claim=(target,auth)=>req('/api/agents/'+target.id+'/claim',{auth,body:{}});
 return {db,env,operator,root,token,rootToken,opToken,publicKey,privateKey,req,jwt,submit,decide,execute,claim,formToken,formPost,setTime:t=>{time=t;}};
}

test('independent authority: exact owner, separate agent tokens, explicit execution and one-time signed claim',async()=>{
 const f=await fixture();try{
  const [status,job]=await f.submit();assert.equal(status,201);assert.equal(job.status,'pending');
  assert.equal((await f.submit())[1].id,job.id);assert.equal((await f.submit(f.operator,'request-one','client-a','printf other'))[0],409);
  assert.equal((await f.req('/owner')).status,403);
  assert.equal((await f.req('/owner',{jwtToken:await f.jwt({sub:'intruder'})})).status,403);
  assert.equal((await f.req('/owner',{jwtToken:await f.jwt({aud:['wrong']})})).status,403);
  assert.equal((await f.req('/owner',{jwtToken:await f.jwt({exp:1})})).status,403);
  assert.equal((await f.req('/owner',{jwtToken:await f.jwt()})).status,200);
  assert.equal((await f.decide(job.id,'approve',null,{source:'https://third-party.test'})).status,403);
  assert.equal((await f.claim(f.operator,f.rootToken)).status,401);
  assert.equal((await (await f.claim(f.operator,f.opToken)).json()).ticket,null);
  assert.equal((await (await f.execute(job.id)).json()).status,'pending');
  assert.equal((await f.decide(job.id,'approve')).status,303);
  assert.equal((await (await f.claim(f.operator,f.opToken)).json()).ticket,null);
  assert.equal((await f.execute(job.id,'client-b')).status,404);
  assert.equal((await (await f.execute(job.id)).json()).status,'ready');
  const claims=await Promise.all([f.claim(f.operator,f.opToken),f.claim(f.operator,f.opToken)]);
  const envelopes=(await Promise.all(claims.map(r=>r.json()))).map(r=>r.ticket).filter(Boolean);
  assert.equal(envelopes.length,1);
  const ticket=await verifyTicket(envelopes[0],f.publicKey,f.operator,now);
  assert.equal(ticket.command,'printf ok');assert.equal(ticket.client,'client-a');assert.equal(ticket.id,job.id);
  await assert.rejects(verifyTicket(envelopes[0],f.publicKey,f.root,now),/different target/);
  await assert.rejects(verifyTicket({...envelopes[0],payload:b64(bytes(JSON.stringify({...ticket,command:'printf changed'})))},f.publicKey,f.operator,now),/signature/);
  const done=await f.req('/api/agents/'+f.operator.id+'/result',{auth:f.opToken,body:{id:job.id,status:'succeeded',exit_code:0,output:'ok'}});assert.equal(done.status,200);
  assert.equal((await f.req('/api/requests/'+job.id+'?client=client-b',{auth:f.token})).status,404);
  assert.equal((await (await f.req('/api/requests/'+job.id+'?client=client-a',{auth:f.token})).json()).output,'ok');
 }finally{f.db.close();}
});

test('root proof is mandatory and single-use; revocation before claim and expiry block execution',async()=>{
 const f=await fixture();try{
  const [,root]=await f.submit(f.root,'root-one'),[,second]=await f.submit(f.root,'root-two');
  assert.equal((await f.decide(root.id,'approve')).status,403);
  assert.equal((await f.decide(root.id,'always',otp(now))).status,400);
  assert.equal((await f.decide(root.id,'approve',otp(now))).status,303);
  assert.equal((await f.decide(second.id,'approve',otp(now))).status,409);
  assert.equal((await (await f.execute(root.id)).json()).status,'ready');
  assert.equal((await f.decide(root.id,'deny')).status,303);
  assert.equal((await (await f.claim(f.root,f.rootToken)).json()).ticket,null);
  f.setTime(now+610000);
  assert.equal((await f.decide(second.id,'approve',otp(now+610000))).status,409);
  const [,third]=await f.submit(f.operator,'operator-revoke');
  assert.equal((await f.decide(third.id,'approve')).status,303);
  await f.execute(third.id);
  assert.equal((await f.req('/api/clients/revoke',{auth:f.token,body:{client:'client-a'}})).status,200);
  assert.equal((await (await f.claim(f.operator,f.opToken)).json()).ticket,null);
 }finally{f.db.close();}
});
test('agent requires independently signed exact target, matching OS account, fresh ticket and durable replay marker',async()=>{
 const f=await fixture();const dir=mkdtempSync(join(tmpdir(),'perch-agent-test-'));try{
  const ticket={version:1,id:crypto.randomUUID(),client:'client-a',target:f.operator,command:'printf agent-proof',cwd:realpathSync('/tmp'),timeout:10,approvedAt:now,claimedAt:now,expiresAt:now+60000};
  const envelope=await signTicket(ticket,f.privateKey);
  const config={target:f.operator,publicKey:f.publicKey,stateDir:realpathSync(dir)};
  let called=0;const deps={now:()=>now,actualUid:f.operator.uid,execute:async approved=>{called++;assert.equal(approved.command,ticket.command);return 'safe-test';}};
  await assert.rejects(executeTicket(envelope,{...config,target:f.root},deps),/identity mismatch/);
  await assert.rejects(executeTicket(envelope,config,{...deps,now:()=>now+60000}),/expired/);
  assert.equal(await executeTicket(envelope,config,deps),'safe-test');
  await assert.rejects(executeTicket(envelope,config,deps),/already consumed/);
  assert.equal(called,1);
 }finally{f.db.close();rmSync(dir,{recursive:true,force:true});}
});

test('verified operator ticket invokes actual harmless shell once, never escalates to root',async()=>{
 if(process.getuid()===0)return;
 const f=await fixture();const dir=mkdtempSync(join(tmpdir(),'perch-agent-shell-'));
 try{
  const t={version:1,id:crypto.randomUUID(),client:'client-a',target:f.operator,command:'printf "operator:%s" "$(/usr/bin/id -u)"',cwd:realpathSync('/tmp'),timeout:10,approvedAt:now,claimedAt:now,expiresAt:now+60000};
  const envelope=await signTicket(t,f.privateKey);
  const result=await executeTicket(envelope,{target:f.operator,publicKey:f.publicKey,stateDir:realpathSync(dir)});
  assert.equal(result.status,'succeeded');assert.equal(result.output,'operator:'+process.getuid());
 }finally{f.db.close();rmSync(dir,{recursive:true,force:true});}
});

test('owner enrolls encrypted root factor in protected UI; no secret exchange, reset or OTP replay',async()=>{
 const f=await fixture();try{
  delete f.env.ROOT_TOTP_SECRET;f.env.MFA_ENCRYPTION_KEY=randomBytes(32).toString('base64url');
  const form=async(path,values={})=>f.formPost(path,values);
  const start='/owner/factor/setup',confirm='/owner/factor/confirm';
  assert.equal((await form(start)).status,403);
  f.env.MFA_ENROLLMENT_ENABLED='true';
  assert.equal((await f.req(start,{jwtToken:await f.jwt({sub:'wrong'}),form:{}})).status,403);
  const setup=await form(start);assert.equal(setup.status,200);
  const secret=(await setup.text()).match(/<pre>([A-Z2-7]{32})<\/pre>/)[1];
  const stored=f.db.prepare('SELECT * FROM owner_factor').get();
  assert.notEqual(stored.ciphertext,secret);assert.equal(stored.state,'pending');
  assert.equal((await form(start)).status,409);
  assert.equal((await form(confirm,{otp:otp(now,secret)})).status,303);
  assert.equal(f.db.prepare('SELECT state FROM owner_factor').get().state,'active');
  assert.equal((await form(start)).status,409);
  const [,job]=await f.submit(f.root,'new-root');
  assert.equal((await f.decide(job.id,'approve',otp(now,secret))).status,403);
  f.setTime(now+30000);
  assert.equal((await f.decide(job.id,'approve',otp(now+30000,secret))).status,303);
  assert.equal((await (await f.req('/owner',{jwtToken:await f.jwt()})).text()).includes(secret),false);
 }finally{f.db.close();}
});

test('Safari null or missing Origin uses owner-bound form proof, not a CSRF bypass',async()=>{
 const f=await fixture();try{
  delete f.env.ROOT_TOTP_SECRET;f.env.MFA_ENROLLMENT_ENABLED='true';
  const token=await f.jwt();
  const page=await f.req('/owner',{jwtToken:token});assert.equal(page.status,200);
  const html=await page.text();
  const csrf=html.match(/action="\/owner\/factor\/setup"><input type="hidden" name="csrf" value="([^"]+)"/)[1];
  const setup='/owner/factor/setup', confirm='/owner/factor/confirm';
  // An unauthenticated request, a foreign site or missing/forged token can't change state.
  assert.equal((await f.req(setup,{form:{csrf},source:'null'})).status,403);
  assert.equal((await f.req(setup,{jwtToken:token,form:{},source:'null'})).status,403);
  assert.equal((await f.req(setup,{jwtToken:token,form:{csrf:csrf.slice(0,-2)+'zz'},source:null})).status,403);
  assert.equal((await f.req(setup,{jwtToken:token,form:{csrf},source:'https://evil.example'})).status,403);
  assert.equal((await f.req(setup,{jwtToken:token,form:{csrf},source:'null',fetchSite:'cross-site'})).status,403);
  assert.equal((await f.req(confirm,{jwtToken:token,form:{csrf},source:'null'})).status,403);
  assert.equal((await f.req(setup,{jwtToken:await f.jwt({iat:Math.floor(now/1000)-30}),form:{csrf},source:'null'})).status,403);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM owner_factor').get().n,0);
  const response=await f.req(setup,{jwtToken:token,form:{csrf},source:'null',fetchSite:'same-origin'});
  assert.equal(response.status,200);
  const body=await response.text(),secret=body.match(/<pre>([A-Z2-7]{32})<\/pre>/)[1];
  const confirmToken=body.match(/action="\/owner\/factor\/confirm"><input type="hidden" name="csrf" value="([^"]+)"/)[1];
  assert.equal((await f.req(confirm,{jwtToken:token,form:{csrf:confirmToken,otp:otp(now,secret)},source:null})).status,303);
  assert.equal(f.db.prepare('SELECT state FROM owner_factor').get().state,'active');
  const [,a]=await f.submit(f.operator,'csrf-a'),[,b]=await f.submit(f.operator,'csrf-b');
  const {jwtToken,csrf:bound}=await f.formToken('/owner/decide',a.id);
  assert.equal((await f.req('/owner/decide',{jwtToken,form:{id:b.id,decision:'approve',csrf:bound},source:'null'})).status,403);
  assert.equal((await f.req('/owner/decide',{jwtToken,form:{id:a.id,decision:'approve'},source:origin})).status,403);
  assert.equal((await f.req('/owner/decide',{jwtToken,form:{id:a.id,decision:'approve',csrf:bound},source:'null'})).status,303);
  f.setTime(now+610000);
  assert.equal((await f.req('/owner/decide',{jwtToken:await f.jwt(),form:{id:b.id,decision:'approve',csrf:bound},source:'null'})).status,403);
 }finally{f.db.close();}
});

test('trusted operator session is owner-selected, exact client/target, revocable and still explicitly dispatched',async()=>{
 const f=await fixture();try{
  const [,a]=await f.submit(f.operator,'trust-anchor'),[,old]=await f.submit(f.operator,'old-pending');
  const grant=(id,minutes,extra={})=>f.formPost('/owner/decide',{id,decision:'trust',minutes:String(minutes)},extra);
  assert.equal((await grant(a.id,0)).status,400);
  assert.equal((await grant(a.id,10081)).status,400);
  assert.equal((await grant(a.id,60,{source:'https://evil.example'})).status,403);
  assert.equal((await grant(a.id,60)).status,303);
  assert.equal((await grant(a.id,60)).status,409);
  const trust=f.db.prepare('SELECT * FROM trusted_sessions').get();assert.equal(trust.expires_at,now+3600000);assert.equal(trust.client,'client-a');assert.equal(trust.target_id,f.operator.id);
  assert.equal(f.db.prepare('SELECT state FROM approvals WHERE id=?').get(a.id).state,'approved');
  assert.equal(f.db.prepare('SELECT state FROM approvals WHERE id=?').get(old.id).state,'pending');
  const [,b]=await f.submit(f.operator,'trusted-next');assert.equal(b.status,'approved');
  assert.equal((await f.submit(f.operator,'trusted-next'))[1].id,b.id);
  assert.equal((await f.submit(f.operator,'trusted-next','client-a','printf changed'))[0],409);
  assert.equal((await f.submit(f.operator,'other-client','client-b'))[1].status,'pending');
  assert.equal((await f.submit(f.root,'root-is-not-trusted'))[1].status,'pending');
  assert.equal((await (await f.claim(f.operator,f.opToken)).json()).ticket,null);
  assert.equal((await (await f.execute(b.id)).json()).status,'ready');
  const page=await (await f.req('/owner',{jwtToken:await f.jwt()})).text();assert.match(page,/Revoke trust now/);assert.match(page,/trusted session/);
  const rev=(id,extra={})=>f.formPost('/owner/trust/revoke',{id},extra);
  assert.equal((await rev(trust.id,{source:'https://evil.example'})).status,403);
  assert.equal((await rev(trust.id)).status,303);
  assert.equal((await rev(trust.id)).status,409);
  assert.equal((await (await f.claim(f.operator,f.opToken)).json()).ticket,null);
  assert.equal((await (await f.execute(b.id)).json()).status,'denied');
  assert.equal((await f.submit(f.operator,'after-revoke'))[1].status,'pending');
 }finally{f.db.close();}
});

test('root trust needs genuine one-time MFA, cannot reuse code cross-mode and expires before a new claim',async()=>{
 const f=await fixture();try{
  const [,a]=await f.submit(f.root,'root-anchor'),[,b]=await f.submit(f.root,'root-manual'),[,c]=await f.submit(f.root,'root-other-client','client-b');
  const grant=(id,minutes,code)=>f.formPost('/owner/decide',{id,decision:'trust',minutes:String(minutes),...(code?{otp:code}:{})});
  assert.equal((await grant(a.id,1441,otp(now))).status,400);
  assert.equal((await grant(a.id,1)).status,403);
  assert.equal((await grant(a.id,1,otp(now))).status,303);
  assert.equal((await f.decide(b.id,'approve',otp(now))).status,409);
  assert.equal((await grant(c.id,1,otp(now))).status,409);
  const [,trusted]=await f.submit(f.root,'root-auto');assert.equal(trusted.status,'approved');
  assert.equal((await f.submit(f.operator,'operator-separate'))[1].status,'pending');
  assert.equal((await (await f.execute(trusted.id)).json()).status,'ready');
  f.setTime(now+59000);
  const ticket=(await (await f.claim(f.root,f.rootToken)).json()).ticket;
  assert.ok(ticket);const validated=await verifyTicket(ticket,f.publicKey,f.root,now+59000);assert.equal(validated.expiresAt,now+60000);
  const [,last]=await f.submit(f.root,'late');assert.equal(last.status,'approved');await f.execute(last.id);
  f.setTime(now+60000);
  assert.equal((await (await f.claim(f.root,f.rootToken)).json()).ticket,null);
  assert.equal((await f.submit(f.root,'after-expiry'))[1].status,'pending');
  await assert.rejects(verifyTicket(ticket,f.publicKey,f.root,now+60000),/expired/);
 }finally{f.db.close();}
});

test('manual root OTP cannot grant a session, client revocation kills trust and target reconfiguration cannot inherit it',async()=>{
 const f=await fixture();try{
  const [,a]=await f.submit(f.root,'manual'),[,b]=await f.submit(f.root,'grant');
  assert.equal((await f.decide(a.id,'approve',otp(now))).status,303);
  assert.equal((await f.formPost('/owner/decide',{id:b.id,decision:'trust',minutes:'60',otp:otp(now)})).status,409);
  f.setTime(now+30000);
  assert.equal((await f.formPost('/owner/decide',{id:b.id,decision:'trust',minutes:'60',otp:otp(now+30000)})).status,303);
  const newRoot={...f.root,label:'New target identity'};f.env.TARGETS_JSON=JSON.stringify([f.operator,newRoot]);
  assert.equal((await f.submit(newRoot,'target-changed'))[1].status,'pending');
  f.env.TARGETS_JSON=JSON.stringify([f.operator,f.root]);
  const [,c]=await f.submit(f.root,'before-client-revocation');assert.equal(c.status,'approved');await f.execute(c.id);
  assert.equal((await f.req('/api/clients/revoke',{auth:f.token,body:{client:'client-a'}})).status,200);
  assert.equal((await (await f.claim(f.root,f.rootToken)).json()).ticket,null);
  assert.equal((await f.submit(f.root,'revoked-client'))[0],403);
  assert.ok(f.db.prepare('SELECT revoked_at FROM trusted_sessions').get().revoked_at);
 }finally{f.db.close();}
});
