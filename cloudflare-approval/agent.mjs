// Run only on an owner-enrolled target, as the configured OS user. This agent
// possesses no signing private key and has no local command submission endpoint.
import { readFileSync, lstatSync, realpathSync, statSync, openSync, closeSync, fsyncSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyTicket, validTarget, jobId } from './protocol.mjs';

export function validateState(dir,uid){
  const s=lstatSync(dir);
  if(realpathSync(dir)!==dir||!s.isDirectory()||s.uid!==uid||(s.mode&0o077)!==0)throw new Error('Invalid private agent state directory');
}
export function reserve(dir,id,uid){
  if(!jobId(id))throw new Error('Invalid job identifier');
  validateState(dir,uid);
  let fd;
  try{fd=openSync(join(dir,id),'wx',0o600);}catch(error){if(error.code==='EEXIST')throw new Error('Approval already consumed');throw error;}
  try{writeFileSync(fd,'consumed\n');fsyncSync(fd);}finally{closeSync(fd);}
  const directory=openSync(dir,'r');try{fsyncSync(directory);}finally{closeSync(directory);}
}
export async function executeTicket(envelope,config,{now=Date.now,actualUid=process.getuid?.(),execute=runShell}={}){
  if(!validTarget(config.target)||actualUid!==config.target.uid)throw new Error('Agent execution identity mismatch');
  const ticket=await verifyTicket(envelope,config.publicKey,config.target,now());
  // Reject symlinks and changed working directories. This is not a command sandbox.
  if(realpathSync(ticket.cwd)!==ticket.cwd||!statSync(ticket.cwd).isDirectory())throw new Error('Working directory changed');
  reserve(config.stateDir,ticket.id,actualUid);
  return execute(ticket);
}
export function runShell(ticket){
  return new Promise(resolve=>{
    const child=spawn('/bin/bash',['--noprofile','--norc','-c',ticket.command],{cwd:ticket.cwd,detached:true,
      env:{PATH:'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',HOME:homedir(),LANG:'C.UTF-8'},stdio:['ignore','pipe','pipe']});
    let output=Buffer.alloc(0),truncated=false,timedOut=false,finished=false;
    function capture(b){const max=65000-output.length;if(max>0)output=Buffer.concat([output,b.subarray(0,max)]);if(b.length>max)truncated=true;}
    function kill(){if(child.pid)try{process.kill(-child.pid,'SIGKILL');}catch{}}
    const timeout=setTimeout(()=>{timedOut=true;kill();},ticket.timeout*1000);
    const done=(code,error)=>{
      if(finished)return;finished=true;clearTimeout(timeout);kill();
      const text=output.toString('utf8')+(truncated?'\n[Truncated]':'')+(timedOut?'\n[Timed out]':'')+(error?'\n[Execution failed]':'');
      // Bound UTF-8 result size even if binary output decoded to replacement characters.
      const bounded=Buffer.from(text).subarray(0,64000).toString('utf8');
      resolve({id:ticket.id,status:code===0&&!timedOut&&!error?'succeeded':'failed',exit_code:code,output:bounded});
    };
    child.stdout.on('data',capture);child.stderr.on('data',capture);
    child.on('error',()=>done(null,true));child.on('close',code=>done(code,false));
  });
}
function loadConfig(path){
  const stat=lstatSync(path),uid=process.getuid?.();
  if(realpathSync(path)!==path||!stat.isFile()||stat.uid!==uid||(stat.mode&0o077)!==0)throw new Error('Agent config must be private and owned by execution account');
  const config=JSON.parse(readFileSync(path,'utf8'));
  const origin=new URL(config.approvalOrigin);
  if(origin.protocol!=='https:'||origin.origin!==config.approvalOrigin||origin.username||origin.password||!validTarget(config.target)||config.target.uid!==uid||
    !/^[A-Za-z0-9_-]{43,128}$/.test(config.token)||!config.publicKey||config.publicKey.d)throw new Error('Invalid agent configuration');
  validateState(config.stateDir,uid);
  return config;
}
async function call(config,path,body){
  const response=await fetch(config.approvalOrigin+'/api/agents/'+config.target.id+'/'+path,{method:'POST',redirect:'error',headers:{Authorization:'Bearer '+config.token,'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new Error('Approval authority request failed');
  return response.json();
}
export async function pollOnce(config){
  const {ticket}=await call(config,'claim',{});
  if(!ticket)return false;
  // Verification failures do not send output or retry; the claim remains consumed.
  const result=await executeTicket(ticket,config);
  await call(config,'result',result);
  return true;
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
  const config=loadConfig(process.argv[2]);
  // One outstanding command per target agent; no reissuing failed claims.
  while(true){
    try{await pollOnce(config);}catch{console.error('Perch agent: request failed; consumed jobs are not replayed');}
    await new Promise(resolve=>setTimeout(resolve,5000));
  }
}
