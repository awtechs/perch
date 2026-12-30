// Run only on an owner-enrolled target, as the configured OS user. This agent
// possesses no signing private key and has no local command submission endpoint.
import { readFileSync, lstatSync, realpathSync, statSync, openSync, closeSync, fsyncSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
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
  // Consume the verified identity before any execution or definitive
  // preflight rejection. Never report a fabricated result for an unverified
  // ticket or an already consumed ID.
  reserve(config.stateDir,ticket.id,actualUid);
  try{
    if(realpathSync(ticket.cwd)!==ticket.cwd||!statSync(ticket.cwd).isDirectory())throw new Error('Directory rejected');
  }catch{
    return {id:ticket.id,status:'failed',exit_code:null,output:'Pre-execution validation failed: working directory unavailable or changed. Command was not executed.'};
  }
  return execute(ticket);
}
export function runShell(ticket){
  return new Promise(resolve=>{
    const child=spawn('/bin/bash',['--noprofile','--norc','-c',ticket.command],{cwd:ticket.cwd,detached:true,
      env:{PATH:'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',HOME:homedir(),LANG:'C.UTF-8'},stdio:['ignore','pipe','pipe']});
    let output=Buffer.alloc(0),truncated=false,timedOut=false,finished=false;
    function capture(b){const max=65000-output.length;if(max>0)output=Buffer.concat([output,b.subarray(0,max)]);if(b.length>max)truncated=true;}
    function kill(){if(child.pid)try{process.kill(-child.pid,'SIGKILL');}catch{}}
    const timeout=setTimeout(()=>{timedOut=true;kill();child.stdout.destroy();child.stderr.destroy();child.unref();done(null,true);},ticket.timeout*1000);
    const done=(code,error)=>{
      if(finished)return;finished=true;clearTimeout(timeout);kill();
      const text=output.toString('utf8')+(truncated?'\n[Truncated]':'')+(timedOut?'\n[Timed out]':'')+(error?'\n[Execution failed]':'');
      // Bound UTF-8 result size even if binary output decoded to replacement characters.
      // JSON escaping and UTF-8 replacement expansion also count against the
      // authority's body limit. Bound the actual serialized result.
      let bounded=Buffer.from(text).subarray(0,64000).toString('utf8');
      while(Buffer.byteLength(bounded)>65536||Buffer.byteLength(JSON.stringify({id:ticket.id,status:'failed',exit_code:code,output:bounded}))>98000)bounded=bounded.slice(0,Math.floor(bounded.length*0.8));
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
function syncDir(dir){const fd=openSync(dir,'r');try{fsyncSync(fd);}finally{closeSync(fd);}}
const pendingName='pending-result.json',tempName='pending-result.tmp';
function pending(config){
  validateState(config.stateDir,config.target.uid);
  const path=join(config.stateDir,pendingName);
  try{
    const st=lstatSync(path);
    if(!st.isFile()||st.uid!==config.target.uid||(st.mode&0o077)!==0||st.size>100000)throw new Error('Invalid result spool');
    const result=JSON.parse(readFileSync(path,'utf8'));
    if(!jobId(result.id)||!['succeeded','failed'].includes(result.status))throw new Error('Invalid result spool');
    return result;
  }catch(error){if(error.code==='ENOENT')return null;throw error;}
}
function persist(config,result){
  validateState(config.stateDir,config.target.uid);
  const existing=pending(config);
  if(existing){
    if(JSON.stringify(existing)!==JSON.stringify(result))throw new Error('Result spool already occupied');
    syncDir(config.stateDir);return;
  }
  const path=join(config.stateDir,tempName);
  // A crash before the atomic rename may leave a temporary file. Never
  // interpret it as an execution ticket or overwrite the committed spool.
  try{unlinkSync(path);}catch(error){if(error.code!=='ENOENT')throw error;}
  const fd=openSync(path,'wx',0o600);
  try{writeFileSync(fd,JSON.stringify(result));fsyncSync(fd);}finally{closeSync(fd);}
  renameSync(path,join(config.stateDir,pendingName));syncDir(config.stateDir);
}
async function reportPending(config,transport){
  const result=pending(config);
  if(!result)return false;
  const ack=await transport(config,'result',result);
  if(ack?.ok!==true)throw new Error('Result was not acknowledged');
  unlinkSync(join(config.stateDir,pendingName));syncDir(config.stateDir);
  return true;
}
// If fsync fails after the command returns, hold the original result in
// bounded process memory and pause new claims. A process crash without a
// committed file is still unknown, never grounds for replay.
const uncommitted=new Map();
export async function pollOnce(config,{transport=call,execute=executeTicket,persistResult=persist}={}){
  // Drain a durable original result first. No new claim can displace it,
  // and network failure never triggers another execution of a consumed job.
  const save=()=>{const result=uncommitted.get(config.stateDir);if(!result)return;
    try{persistResult(config,result);}catch{throw new Error('Result spool write failed; new claims paused');}
    uncommitted.delete(config.stateDir);
  };
  const report=async()=>{try{return await reportPending(config,transport);}catch{throw new Error('Durable result pending; new claims paused');}};
  save();
  if(await report())return true;
  const {ticket}=await transport(config,'claim',{});
  if(!ticket)return false;
  const result=await execute(ticket,config);
  uncommitted.set(config.stateDir,result);save();
  await report();
  return true;
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
  const config=loadConfig(process.argv[2]);
  // One outstanding command per target agent; no reissuing failed claims.
  while(true){
    try{await pollOnce(config);}catch(error){
      const safe=['Result spool write failed; new claims paused','Durable result pending; new claims paused'].includes(error?.message)?error.message:'Request or ticket processing failed; consumed jobs are not replayed';
      console.error('Perch agent: '+safe);
    }
    await new Promise(resolve=>setTimeout(resolve,5000));
  }
}
