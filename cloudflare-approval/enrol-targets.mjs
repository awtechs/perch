// Owner executes once directly on the selected managed node, not through the agent.
import {lstatSync,realpathSync,writeFileSync,chmodSync,chownSync,existsSync} from 'node:fs';
import {randomBytes,createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {validTarget} from './protocol.mjs';
const [origin,node,operator,x,y]=process.argv.slice(2);
if(process.getuid()!==0||process.argv.length!==7||! /^[a-z0-9][a-z0-9_-]{0,63}$/.test(node)||! /^[a-z][a-z0-9_-]{0,31}$/.test(operator)||! /^[A-Za-z0-9_-]{43}$/.test(x)||! /^[A-Za-z0-9_-]{43}$/.test(y))throw Error('Invalid owner enrolment arguments');
const url=new URL(origin);if(url.protocol!=='https:'||url.origin!==origin||url.username||url.password)throw Error('Invalid independent authority origin');
if(execFileSync('/usr/bin/hostname',['-s'],{encoding:'utf8'}).trim()!==node)throw Error('Wrong node');
const uid=Number(execFileSync('/usr/bin/id',['-u',operator],{encoding:'utf8'}).trim()),gid=Number(execFileSync('/usr/bin/id',['-g',operator],{encoding:'utf8'}).trim());
const publicKey={key_ops:['verify'],ext:true,kty:'EC',x,y,crv:'P-256'};
await crypto.subtle.importKey('jwk',publicKey,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
const dir='/etc/perch-edge-agent',s=lstatSync(dir);
if(realpathSync(dir)!==dir||!s.isDirectory()||s.uid!==0||(s.mode&0o022)!==0)throw Error('Unsafe owner configuration directory');
const targets=[{id:node+'-operator',node,mode:'operator',uid,label:node+' operator'},{id:node+'-root',node,mode:'root',uid:0,label:node+' root'}];
if(targets.some(t=>!validTarget(t)))throw Error('Invalid target');
const files=[join(dir,operator+'.json'),join(dir,'root.json'),join(dir,'requester.env')];
if(files.some(existsSync))throw Error('Existing enrolment; refusing overwrite');
const token=()=>randomBytes(32).toString('base64url'),hash=v=>createHash('sha256').update(v).digest('base64url');
const requester=token(),agentTokens=[token(),token()];
for(let i=0;i<2;i++){
  const account=i?'root':operator;
  const config={approvalOrigin:origin,target:targets[i],publicKey,token:agentTokens[i],stateDir:'/var/lib/perch-edge-agent-'+account};
  writeFileSync(files[i],JSON.stringify(config)+'\n',{flag:'wx',mode:0o600});
  chownSync(files[i],i?0:uid,i?0:gid);chmodSync(files[i],0o600);
}
writeFileSync(files[2],'EDGE_APPROVAL_ORIGIN='+origin+'\nEDGE_REQUESTER_TOKEN='+requester+'\nEDGE_DEFAULT_TARGET='+targets[0].id+'\n',{flag:'wx',mode:0o600});
console.log('TARGETS_JSON='+JSON.stringify(targets));
console.log('REQUESTER_TOKEN_HASH='+hash(requester));
console.log('AGENT_TOKEN_HASHES_JSON='+JSON.stringify(Object.fromEntries(targets.map((t,i)=>[t.id,hash(agentTokens[i])]))));
