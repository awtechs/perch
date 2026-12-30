import {safeId,jobId,validCwd,validCommand,validTarget,signTicket,bytes} from './protocol.mjs';
import {ownerIdentity,verifyBearer} from './access.mjs';
import {factorStatus,beginFactor,allowRootAttempt,confirmFactor,verifyRootFactor} from './factor.mjs';
import {ownerForms} from './csrf.mjs';
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const escape=value=>String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const html=(body,status=200)=>new Response('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Perch approvals</title><style>body{font:16px system-ui;max-width:760px;margin:auto;padding:24px;background:#eef2f6;color:#142333}article{background:white;padding:20px;border-radius:16px;margin:16px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#102233;color:white;padding:16px;border-radius:10px}button,input{font:inherit;padding:12px;margin:5px}button{cursor:pointer}h1{letter-spacing:-.05em}</style>'+body+'</html>',{status,headers:{'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}});
function targets(env){
  const items=JSON.parse(env.TARGETS_JSON);
  if(!Array.isArray(items)||items.length<1||items.length>32||items.some(t=>!validTarget(t))||new Set(items.map(t=>t.id)).size!==items.length)throw new Error('Targets invalid');
  return items.map(({id,node,mode,uid,label})=>({id,node,mode,uid,label}));
}
const targetFor=(env,id)=>targets(env).find(t=>t.id===id);
function sameTarget(a,b){return JSON.stringify(a)===JSON.stringify(b);}
const rowTarget=row=>JSON.parse(row.target_json);
const query=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
async function limitedBody(request,max=100000){
  const claimed=Number(request.headers.get('Content-Length')??0);
  if(claimed>max)throw new Error('Request too large');
  const reader=request.body?.getReader();if(!reader)throw new Error('Body required');
  let size=0;const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:false});let text='';
  try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max){await reader.cancel();throw new Error('Request too large');}text+=decoder.decode(value,{stream:true});}return text+decoder.decode();}
  finally{reader.releaseLock();}
}
const readJSON=async request=>JSON.parse(await limitedBody(request));
const activeTrustSQL = `EXISTS(SELECT 1 FROM trusted_sessions ts WHERE ts.id=approvals.trust_session_id AND ts.client=approvals.client AND ts.target_id=approvals.target_id AND ts.target_json=approvals.target_json AND ts.revoked_at IS NULL AND ts.expires_at>?)`;
const trustGuardSQL = `(approvals.trust_session_id IS NULL OR ${activeTrustSQL})`;
const maxTrustMinutes=target=>target.mode==='root'?1440:10080;
// Claims are never reissued. After ticket validity + command timeout + reporting
// grace, present an explicitly unknown outcome instead of a perpetual running
// state. Keep the durable claim intact so late, authenticated results reconcile.
const claimOverdue=(row,now)=>row.state==='claimed'&&now>=Math.min(row.expires_at,row.claimed_at+60000)+row.timeout*1000+30000;
const publicRow=(row,now)=>{const unknown=claimOverdue(row,now);return {id:row.id,status:unknown?'failed':row.state,target:rowTarget(row),created_at:row.created_at,expires_at:row.expires_at,output:unknown?'Execution outcome unknown: result not received. Do not retry until target state is verified. A late original result may reconcile this status.':row.output,exit_code:row.exit_code,phase:unknown?'outcome_unknown':row.state,outcome_unknown:unknown,claimed_at:row.claimed_at};};
async function expire(env,now){
  await query(env,`UPDATE approvals SET state=CASE WHEN expires_at<=? THEN 'expired' ELSE 'denied' END
    WHERE state IN ('pending','approved','ready') AND (expires_at<=? OR (trust_session_id IS NOT NULL AND NOT ${activeTrustSQL}))`,now,now,now).run();
}
async function agentTarget(request,env,id){
  const target=targetFor(env,id);if(!target)return null;
  const hashes=JSON.parse(env.AGENT_TOKEN_HASHES_JSON);
  return await verifyBearer(request,hashes[id])?target:null;
}
async function api(request,env,url,now){
  if(url.pathname==='/api/targets'&&request.method==='GET'){
    if(!await verifyBearer(request,env.REQUESTER_TOKEN_HASH))return json({error:'Unauthorised'},401);
    return json({targets:targets(env)});
  }
  if(url.pathname==='/api/requests'&&request.method==='POST'){
    if(!await verifyBearer(request,env.REQUESTER_TOKEN_HASH))return json({error:'Unauthorised'},401);
    const p=await readJSON(request),target=targetFor(env,p.target_id);
    if(!target||!safeId(p.client)||!safeId(p.request_key)||!validCommand(p.command)||!validCwd(p.cwd)||!Number.isInteger(p.timeout)||p.timeout<1||p.timeout>300)return json({error:'Invalid request'},400);
    await expire(env,now);
    if(await query(env,'SELECT 1 FROM revoked_clients WHERE client=?',p.client).first())return json({error:'Client revoked'},403);
    const id=crypto.randomUUID();
    const row=await query(env,`INSERT INTO approvals(id,client,request_key,target_id,target_json,command,cwd,timeout,state,created_at,expires_at,approved_at,owner_sub,trust_session_id)
      SELECT ?,?,?,?,?,?,?,?,CASE WHEN ts.id IS NULL THEN 'pending' ELSE 'approved' END,?,MIN(?,COALESCE(ts.expires_at,?)),CASE WHEN ts.id IS NULL THEN NULL ELSE ? END,ts.owner_sub,ts.id
      FROM (SELECT 1) LEFT JOIN trusted_sessions ts ON ts.id=(SELECT id FROM trusted_sessions WHERE client=? AND target_id=? AND target_json=? AND revoked_at IS NULL AND expires_at>? ORDER BY created_at DESC,id LIMIT 1)
      WHERE (SELECT COUNT(*) FROM approvals WHERE state IN ('pending','approved','ready'))<100 AND NOT EXISTS(SELECT 1 FROM revoked_clients WHERE client=?)
      ON CONFLICT(client,request_key) DO NOTHING RETURNING *`,id,p.client,p.request_key,target.id,JSON.stringify(target),p.command,p.cwd,p.timeout,now,now+600000,now+600000,now,p.client,target.id,JSON.stringify(target),now,p.client).first();
    const existing=row??await query(env,'SELECT * FROM approvals WHERE client=? AND request_key=?',p.client,p.request_key).first();
    if(!existing)return json({error:'Queue full'},429);
    if(!sameTarget(target,rowTarget(existing))||existing.command!==p.command||existing.cwd!==p.cwd||existing.timeout!==p.timeout)return json({error:'Idempotency conflict'},409);
    return json({...publicRow(existing,now),approval_url:env.APPROVAL_ORIGIN+'/owner'},row?201:200);
  }
  const status=url.pathname.match(/^\/api\/requests\/([0-9a-f-]+)$/);
  if(status&&request.method==='GET'){
    if(!await verifyBearer(request,env.REQUESTER_TOKEN_HASH))return json({error:'Unauthorised'},401);
    if(!jobId(status[1])||!safeId(url.searchParams.get('client')))return json({error:'Invalid request'},400);
    await expire(env,now);
    const row=await query(env,'SELECT * FROM approvals WHERE id=? AND client=?',status[1],url.searchParams.get('client')).first();
    return row?json(publicRow(row,now)):json({error:'Not found'},404);
  }
  const execute=url.pathname.match(/^\/api\/requests\/([0-9a-f-]+)\/execute$/);
  if(execute&&request.method==='POST'){
    if(!await verifyBearer(request,env.REQUESTER_TOKEN_HASH))return json({error:'Unauthorised'},401);
    const p=await readJSON(request);
    if(!jobId(execute[1])||!safeId(p.client))return json({error:'Invalid request'},400);
    await expire(env,now);
    if(await query(env,'SELECT 1 FROM revoked_clients WHERE client=?',p.client).first())return json({error:'Client revoked'},403);
    const updated=await query(env,`UPDATE approvals SET state='ready' WHERE id=? AND client=? AND state='approved' AND expires_at>? AND ${trustGuardSQL} AND NOT EXISTS(SELECT 1 FROM revoked_clients WHERE client=approvals.client) RETURNING *`,execute[1],p.client,now,now).first();
    const row=updated??await query(env,'SELECT * FROM approvals WHERE id=? AND client=?',execute[1],p.client).first();
    return row?json(publicRow(row,now)):json({error:'Not found'},404);
  }
  if(url.pathname==='/api/clients/revoke'&&request.method==='POST'){
    if(!await verifyBearer(request,env.REQUESTER_TOKEN_HASH))return json({error:'Unauthorised'},401);
    const p=await readJSON(request);
    if(!safeId(p.client))return json({error:'Invalid client'},400);
    await query(env,'INSERT INTO revoked_clients(client,revoked_at) VALUES (?,?) ON CONFLICT(client) DO NOTHING',p.client,now).run();
    await query(env,"UPDATE trusted_sessions SET revoked_at=? WHERE client=? AND revoked_at IS NULL",now,p.client).run();
    await query(env,"UPDATE approvals SET state='denied' WHERE client=? AND state IN ('pending','approved','ready')",p.client).run();
    return json({ok:true});
  }
  const claim=url.pathname.match(/^\/api\/agents\/([a-zA-Z0-9_-]+)\/claim$/);
  if(claim&&request.method==='POST'){
    const target=await agentTarget(request,env,claim[1]);if(!target)return json({error:'Unauthorised'},401);
    await expire(env,now);
    // One durable conditional state transition, no re-issuing a consumed command.
    const row=await query(env,`UPDATE approvals SET state='claimed',claimed_at=? WHERE id=(SELECT id FROM approvals
      WHERE state='ready' AND target_id=? AND target_json=? AND expires_at>? AND ${trustGuardSQL} AND NOT EXISTS(SELECT 1 FROM revoked_clients WHERE client=approvals.client) ORDER BY approved_at,id LIMIT 1)
      AND state='ready' AND expires_at>? AND ${trustGuardSQL} RETURNING *`,now,target.id,JSON.stringify(target),now,now,now,now).first();
    if(!row)return json({ticket:null});
    const envelope=await signTicket({version:1,id:row.id,client:row.client,target,command:row.command,cwd:row.cwd,timeout:row.timeout,
      approvedAt:row.approved_at,claimedAt:now,expiresAt:Math.min(row.expires_at,now+60000)},JSON.parse(env.SIGNING_PRIVATE_JWK));
    return json({ticket:envelope});
  }
  const result=url.pathname.match(/^\/api\/agents\/([a-zA-Z0-9_-]+)\/result$/);
  if(result&&request.method==='POST'){
    const target=await agentTarget(request,env,result[1]);if(!target)return json({error:'Unauthorised'},401);
    const p=await readJSON(request);
    if(!jobId(p.id)||!['succeeded','failed'].includes(p.status)||!(p.exit_code===null||Number.isInteger(p.exit_code)&&p.exit_code>=0&&p.exit_code<=255)||typeof p.output!=='string'||bytes(p.output).length>65536||p.status==='succeeded'&&p.exit_code!==0)return json({error:'Invalid result'},400);
    const row=await query(env,"UPDATE approvals SET state=?,completed_at=?,exit_code=?,output=? WHERE id=? AND target_id=? AND target_json=? AND state='claimed' RETURNING id",p.status,now,p.exit_code,p.output,p.id,target.id,JSON.stringify(target)).first();
    if(row)return json({ok:true});
    // Delivery ACK can be lost after the transaction commits. Accept only byte-
    // identical results from the same enrolled target; never overwrite an outcome.
    const duplicate=await query(env,"SELECT id FROM approvals WHERE id=? AND target_id=? AND target_json=? AND state=? AND exit_code IS ? AND output=?",p.id,target.id,JSON.stringify(target),p.status,p.exit_code,p.output).first();
    return duplicate?json({ok:true,duplicate:true}):json({error:'Claim not found or result conflicts'},409);
  }
  return json({error:'Not found'},404);
}
async function owner(request,env,url,now,deps){
  let identity;try{identity=await ownerIdentity(request,env,deps.fetch,now);}catch{return html('<h1>Owner authentication required</h1>',403);}
  const csrf=await ownerForms(request,env,identity,now);
  const hidden=async(path,id='')=>'<input type="hidden" name="csrf" value="'+escape(await csrf.issue(path,id))+'">';
  const invalidForm=()=>html('<h1>Invalid or expired approval form</h1><p><a href="/owner">Return to approvals and try again.</a></p>',403);
  if(request.method==='GET'&&url.pathname==='/owner'){
    await expire(env,now);
    const sessions=await query(env,"SELECT id,client,target_json,created_at,expires_at FROM trusted_sessions WHERE revoked_at IS NULL AND expires_at>? ORDER BY expires_at LIMIT 100",now).all();
    const trustedCards=(await Promise.all(sessions.results.map(async t=>{const target=JSON.parse(t.target_json);return '<article><strong>'+escape(target.label)+' · '+escape(target.mode)+'</strong><p>Trusted client <code>'+escape(t.client)+'</code></p><p>Expires '+escape(new Date(t.expires_at).toISOString())+' UTC. Already claimed jobs may continue.</p><form action="/owner/trust/revoke" method="post"><input type="hidden" name="id" value="'+escape(t.id)+'">'+await hidden('/owner/trust/revoke',t.id)+'<button>Revoke trust now</button></form></article>';}))).join('');
    const rows=await query(env,"SELECT * FROM approvals ORDER BY CASE state WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, created_at DESC LIMIT 100").all();
    const cards=(await Promise.all(rows.results.map(async r=>{const t=rowTarget(r);return '<article><strong>'+escape(t.label)+' · '+escape(t.mode)+' · '+escape(claimOverdue(r,now)?'outcome unknown — verify target before retry':r.state)+(r.trust_session_id?' · trusted session':'')+'</strong><p>Node '+escape(t.node)+' · UID '+t.uid+' · Client '+escape(r.client)+'</p><pre>'+escape(r.command)+'</pre><p>Directory: '+escape(r.cwd)+' · '+r.timeout+'s</p>'+
      (r.state==='pending'||r.state==='approved'||r.state==='ready'?'<form action="/owner/decide" method="post"><input type="hidden" name="id" value="'+escape(r.id)+'">'+await hidden('/owner/decide',r.id)+
      (r.state==='pending'?(t.mode==='root'?'<p>Root access requires a fresh authenticator code.</p><input name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required>':'')+'<button name="decision" value="approve">Approve once</button><p><label>Trust this client on this exact target for <input type="number" name="minutes" min="1" max="'+maxTrustMinutes(t)+'" value="60" inputmode="numeric"> minutes</label> (up to '+(t.mode==='root'?'24 hours':'7 days')+').</p><p>This grants arbitrary '+escape(t.mode)+' commands until expiry or revocation. '+(t.mode==='root'?'Root has full control of the server. ':'')+'Already running commands are not stopped by revocation.</p><button name="decision" value="trust">Approve and trust for selected period</button>':'')+
      '<button formnovalidate name="decision" value="deny">Deny / revoke</button></form>':'')+(r.output?'<details><summary>Output</summary><pre>'+escape(r.output)+'</pre></details>':'')+'</article>';}))).join('');
    const status=await factorStatus(env,identity.sub,now);
    const security='<article><h2>Root authenticator</h2><p>Status: '+escape(status)+'</p>'+
      (status==='unconfigured'&&env.MFA_ENROLLMENT_ENABLED==='true'?'<form method="post" action="/owner/factor/setup">'+await hidden('/owner/factor/setup')+'<button>Set up authenticator</button></form>':
      status==='pending'?'<form method="post" action="/owner/factor/confirm">'+await hidden('/owner/factor/confirm')+'<label>Authenticator code <input name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label><button>Confirm enrollment</button></form>':'')+'</article>';
    return html('<h1>Perch approvals</h1><p>Independent approval authority · '+escape(identity.email)+'</p>'+security+'<h2>Trusted sessions</h2><p>Trust is scoped to one client and one execution target. Set the duration when approving a pending command. Revoke at any time.</p>'+(trustedCards||'<p>No active trusted sessions.</p>')+'<h2>Command requests</h2>'+cards);
  }
  if(request.method==='POST'&&['/owner/factor/setup','/owner/factor/confirm'].includes(url.pathname)){
    const form=new URLSearchParams(await limitedBody(request,4096));
    if(!await csrf.verify(url.pathname,'',form.get('csrf')))return invalidForm();
    if(env.MFA_ENROLLMENT_ENABLED!=='true')return html('<h1>Enrollment unavailable</h1>',403);
    if(url.pathname==='/owner/factor/setup'){
      try{
        const secret=await beginFactor(env,identity.sub,now);
        return html('<h1>Set up root authenticator</h1><p>In your authenticator, add a time-based account named Perch Root and enter this key. This is displayed once. Do not share it.</p><pre>'+escape(secret)+'</pre><form method="post" action="/owner/factor/confirm">'+await hidden('/owner/factor/confirm')+'<label>Authenticator code <input name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label><button>Confirm enrollment</button></form>');
      }catch{return html('<h1>Enrollment unavailable</h1><p>Wait until any pending enrollment expires or contact the account owner.</p>',409);}
    }
    if(!await allowRootAttempt(env,now))return html('<h1>Root approval rate limit</h1>',429);
    return await confirmFactor(env,identity.sub,form.get('otp'),now)?new Response(null,{status:303,headers:{Location:'/owner'}}):html('<h1>Invalid or expired authenticator enrollment</h1>',403);
  }
  if(request.method==='POST'&&url.pathname==='/owner/trust/revoke'){
    const form=new URLSearchParams(await limitedBody(request,4096)),id=form.get('id');
    if(!jobId(id)||!await csrf.verify(url.pathname,id,form.get('csrf')))return invalidForm();
    const revoked=await query(env,"UPDATE trusted_sessions SET revoked_at=? WHERE id=? AND owner_sub=? AND revoked_at IS NULL AND expires_at>? RETURNING id",now,id,identity.sub,now).first();
    if(!revoked)return html('<h1>Trust already expired or revoked</h1>',409);
    await expire(env,now);
    return new Response(null,{status:303,headers:{Location:'/owner'}});
  }
  if(request.method==='POST'&&url.pathname==='/owner/decide'){
    const form=new URLSearchParams(await limitedBody(request,4096)),id=form.get('id'),decision=form.get('decision');
    if(!jobId(id)||!['approve','deny','trust'].includes(decision))return html('<h1>Invalid request</h1>',400);
    if(!await csrf.verify('/owner/decide',id,form.get('csrf')))return invalidForm();
    const row=await query(env,'SELECT * FROM approvals WHERE id=?',id).first();
    if(!row||row.expires_at<=now||!['pending','approved','ready'].includes(row.state))return html('<h1>Request unavailable</h1>',409);
    if(decision==='deny'){
      const updated=await query(env,"UPDATE approvals SET state='denied',owner_sub=? WHERE id=? AND state IN ('pending','approved','ready') AND expires_at>? RETURNING id",identity.sub,id,now).first();
      return updated?new Response(null,{status:303,headers:{Location:'/owner'}}):html('<h1>Request already consumed</h1>',409);
    }
    const target=targetFor(env,row.target_id);
    if(!target||!sameTarget(target,rowTarget(row))||row.state!=='pending')return html('<h1>Target changed or request already decided</h1>',409);
    const minutes=Number(form.get('minutes'));
    if(decision==='trust'&&(!/^\d+$/.test(form.get('minutes')??'')||!Number.isSafeInteger(minutes)||minutes<1||minutes>maxTrustMinutes(target)))return html('<h1>Invalid trust duration</h1>',400);
    let step=null;
    if(target.mode==='root'){
      if(!await allowRootAttempt(env,now))return html('<h1>Root approval rate limit</h1>',429);
      step=await verifyRootFactor(env,identity.sub,form.get('otp'),now);
      if(step===null)return html('<h1>Invalid authenticator code</h1>',403);
    }
    try{
      if(decision==='trust'){
        const session=crypto.randomUUID(),ends=now+minutes*60000;
        const grantStatement=query(env,`INSERT INTO trusted_sessions(id,grant_request_id,client,target_id,target_json,owner_sub,created_at,expires_at,root_step)
          SELECT ?,a.id,a.client,a.target_id,a.target_json,?,?,?,? FROM approvals a WHERE a.id=? AND a.state='pending' AND a.expires_at>? AND a.target_json=?
          AND NOT EXISTS(SELECT 1 FROM revoked_clients WHERE client=a.client)
          AND NOT EXISTS(SELECT 1 FROM approvals WHERE root_step=?)
          AND (SELECT COUNT(*) FROM trusted_sessions WHERE revoked_at IS NULL AND expires_at>?)<100
          AND NOT EXISTS(SELECT 1 FROM trusted_sessions t WHERE t.client=a.client AND t.target_id=a.target_id AND t.target_json=a.target_json AND t.revoked_at IS NULL AND t.expires_at>?) RETURNING id`,session,identity.sub,now,ends,step,id,now,JSON.stringify(target),step,now,now);
        // Create the grant and approve its anchor in a single D1 transaction.
        const anchorStatement=query(env,`UPDATE approvals SET state='approved',approved_at=?,owner_sub=?,trust_session_id=?,expires_at=MIN(expires_at,?) WHERE id=? AND state='pending' AND expires_at>? AND EXISTS(SELECT 1 FROM trusted_sessions t WHERE t.id=? AND t.grant_request_id=approvals.id AND t.revoked_at IS NULL AND t.expires_at>?) AND NOT EXISTS(SELECT 1 FROM revoked_clients WHERE client=approvals.client) RETURNING id`,now,identity.sub,session,ends,id,now,session,now);
        const [granted,approved]=await env.DB.batch([grantStatement,anchorStatement]);
        if(granted.results?.length!==1||approved.results?.length!==1)return html('<h1>Trust unavailable or already active</h1>',409);
        return new Response(null,{status:303,headers:{Location:'/owner'}});
      }
      const updated=await query(env,"UPDATE approvals SET state='approved',approved_at=?,owner_sub=?,root_step=? WHERE id=? AND state='pending' AND expires_at>? AND NOT EXISTS(SELECT 1 FROM trusted_sessions WHERE root_step=?) AND NOT EXISTS(SELECT 1 FROM revoked_clients WHERE client=approvals.client) RETURNING id",now,identity.sub,step,id,now,step).first();
      return updated?new Response(null,{status:303,headers:{Location:'/owner'}}):html('<h1>Request already decided</h1>',409);
    }catch{return html('<h1>Code already used or approval unavailable</h1>',409);}
  }
  return html('<h1>Not found</h1>',404);
}
export async function handle(request,env,deps={fetch,now:Date.now}){
  try{
    const url=new URL(request.url),now=deps.now();
    if(url.origin!==env.APPROVAL_ORIGIN||url.protocol!=='https:')return json({error:'Unexpected origin'},421);
    if(url.pathname==='/owner'||url.pathname.startsWith('/owner/'))return await owner(request,env,url,now,deps);
    if(url.pathname.startsWith('/api/'))return await api(request,env,url,now);
    return json({error:'Not found'},404);
  }catch{return json({error:'Request could not be completed'},400);}
}
export default {fetch(request,env){return handle(request,env);}};
