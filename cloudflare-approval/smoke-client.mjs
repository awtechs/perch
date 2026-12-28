// Fixed, harmless production smoke client. Never accepts arbitrary shell text.
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {safeId,jobId} from './protocol.mjs';
const env=Object.fromEntries(readFileSync('/etc/perch-edge-agent/requester.env','utf8').trim().split('\n').map(line=>{const n=line.indexOf('=');return [line.slice(0,n),line.slice(n+1)];}));
const origin=new URL(env.EDGE_APPROVAL_ORIGIN);
if(origin.protocol!=='https:'||origin.origin!==env.EDGE_APPROVAL_ORIGIN||! /^[A-Za-z0-9_-]{43}$/.test(env.EDGE_REQUESTER_TOKEN)||!safeId(env.EDGE_DEFAULT_TARGET)||!env.EDGE_DEFAULT_TARGET.endsWith('-operator'))throw Error('Configuration invalid');
const client='perch-install-smoke',node=env.EDGE_DEFAULT_TARGET.slice(0,-9);
const [action,mode,id]=process.argv.slice(2);
if(!['request','status','execute'].includes(action)||!['operator','root'].includes(mode))throw Error('Choose request, status or execute and a smoke target mode');
const target=node+'-'+mode;
const call=async(path,body)=>{
 const response=await fetch(origin.origin+path,{method:body?'POST':'GET',redirect:'error',headers:{Authorization:'Bearer '+env.EDGE_REQUESTER_TOKEN,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(10000)});
 if(!response.ok)throw Error('Authority returned '+response.status);
 return response.json();
};
const view=r=>({id:r.id,status:r.status,target:r.target.id,uid:r.target.uid,exit_code:r.exit_code,output:r.output});
if(action==='request'){
 const r=await call('/api/requests',{client,request_key:randomUUID(),target_id:target,command:'id -u',cwd:'/',timeout:10});
 console.log(JSON.stringify(view(r)));
}else{
 if(!jobId(id))throw Error('Exact test request identifier required');
 const r=await call('/api/requests/'+id+'?client='+client);
 if(r.target.id!==target)throw Error('Target does not match test');
 if(action==='execute'){
   if(r.status!=='approved')throw Error('Owner has not approved this exact test');
   console.log(JSON.stringify(view(await call('/api/requests/'+id+'/execute',{client}))));
 }else console.log(JSON.stringify(view(r)));
}
