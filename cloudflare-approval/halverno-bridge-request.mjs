// Fixed requester, never grants or decides approval. Owner approves exact root job in the external portal.
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
const env=Object.fromEntries(readFileSync('/etc/perch-edge-agent/requester.env','utf8').trim().split('\n').map(line=>{const n=line.indexOf('=');return [line.slice(0,n),line.slice(n+1)];}));
const origin='https://perch-approvals.halverno.com';
if(env.EDGE_APPROVAL_ORIGIN!==origin||! /^[A-Za-z0-9_-]{43}$/.test(env.EDGE_REQUESTER_TOKEN)||env.EDGE_DEFAULT_TARGET!=='halverno-01-operator')throw Error('Unexpected requester configuration');
const client='perch-bridge-canary-20261228';
const command="set -euo pipefail; umask 077; d=$(mktemp -d /tmp/perch-bridge-canary.XXXXXX); trap 'rm -rf -- \"$d\"' EXIT; curl --proto '=https' -fsSL --max-time 20 'https://raw.githubusercontent.com/awtechs/perch/bc8c894d3cce666b239a0fd016ddf193704922ff/cloudflare-approval/halverno-bridge-canary.py' -o \"$d/canary.py\"; printf '%s  %s\\n' 'b3708f2771e3daaf959303ea9ae412def35da855b4d1f7250a2f1a25cea84c2c' \"$d/canary.py\" | sha256sum -c -; /usr/bin/python3 \"$d/canary.py\"";
const call=async(path,body)=>{
 const r=await fetch(origin+path,{method:body?'POST':'GET',redirect:'error',headers:{Authorization:'Bearer '+env.EDGE_REQUESTER_TOKEN,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(10000)});
 if(!r.ok)throw Error('Authority returned '+r.status);return r.json();
};
const job=await call('/api/requests',{client,request_key:randomUUID(),target_id:'halverno-01-root',command,cwd:'/',timeout:300});
if(job.target?.id!=='halverno-01-root'||job.target?.uid!==0||! /^[a-f0-9-]{36}$/.test(job.id)||job.status!=='pending')throw Error('Unexpected returned job');
console.log(JSON.stringify({id:job.id,status:job.status,approval_url:origin+'/owner',expires_at:job.expires_at}),{});
const deadline=Date.now()+240000;
while(Date.now()<deadline){
 await new Promise(r=>setTimeout(r,2000));
 const current=await call('/api/requests/'+job.id+'?client='+client);
 if(current.target?.id!=='halverno-01-root'||current.target?.uid!==0)throw Error('Target changed');
 if(current.status==='approved'){
   const result=await call('/api/requests/'+job.id+'/execute',{client});
   console.log(JSON.stringify({id:job.id,status:result.status,approval_url:origin+'/owner'}));break;
 }
 if(current.status!=='pending'){console.log(JSON.stringify({id:job.id,status:current.status}));break;}
}
