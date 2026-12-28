import {bytes,b64,unb64} from './protocol.mjs';
import {rootStep} from './access.mjs';

const encodeSecret=()=>{
  const raw=crypto.getRandomValues(new Uint8Array(20));let bits=0,value=0,out='';
  for(const b of raw){value=(value<<8)|b;bits+=8;while(bits>=5){bits-=5;out+='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[(value>>bits)&31];}}
  return out;
};
async function encryptionKey(env){
  const raw=unb64(env.MFA_ENCRYPTION_KEY);
  if(raw.length!==32)throw new Error('MFA enrollment not configured');
  return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
}
async function seal(env,sub,secret){
  const key=await encryptionKey(env),iv=crypto.getRandomValues(new Uint8Array(12));
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:bytes('perch-root-factor:'+sub)},key,bytes(secret));
  return {ciphertext:b64(ciphertext),iv:b64(iv)};
}
async function open(env,sub,row){
  const data=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(row.iv),additionalData:bytes('perch-root-factor:'+sub)},await encryptionKey(env),unb64(row.ciphertext));
  return new TextDecoder('utf-8',{fatal:true,ignoreBOM:false}).decode(data);
}
const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
export async function factorStatus(env,sub,now){
  if(env.ROOT_TOTP_SECRET)return 'active';
  const row=await q(env,'SELECT state,expires_at FROM owner_factor WHERE owner_sub=?',sub).first();
  if(row?.state==='active')return 'active';
  if(row?.state==='pending'&&row.expires_at>now)return 'pending';
  return 'unconfigured';
}
export async function beginFactor(env,sub,now){
  if(env.MFA_ENROLLMENT_ENABLED!=='true'||env.ROOT_TOTP_SECRET)throw new Error('Enrollment unavailable');
  const secret=encodeSecret(),encrypted=await seal(env,sub,secret);
  const row=await q(env,`INSERT INTO owner_factor(owner_sub,ciphertext,iv,state,expires_at)
    VALUES (?,?,?,'pending',?) ON CONFLICT(owner_sub) DO UPDATE SET ciphertext=excluded.ciphertext,iv=excluded.iv,state='pending',expires_at=excluded.expires_at,confirmed_step=NULL
    WHERE owner_factor.state='pending' AND owner_factor.expires_at<=? RETURNING owner_sub`,sub,encrypted.ciphertext,encrypted.iv,now+600000,now).first();
  if(!row)throw new Error('Factor already active or enrollment pending');
  return secret;
}
export async function allowRootAttempt(env,now){
  const bucket=Math.floor(now/900000);
  return !!await q(env,`INSERT INTO root_attempts(bucket,attempts) VALUES (?,1)
    ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1 WHERE attempts<5 RETURNING attempts`,bucket).first();
}
export async function confirmFactor(env,sub,code,now){
  if(env.MFA_ENROLLMENT_ENABLED!=='true'||env.ROOT_TOTP_SECRET)return false;
  const row=await q(env,"SELECT * FROM owner_factor WHERE owner_sub=? AND state='pending' AND expires_at>?",sub,now).first();
  if(!row)return false;
  const step=await rootStep(await open(env,sub,row),code,now);
  if(step===null)return false;
  return !!await q(env,"UPDATE owner_factor SET state='active',confirmed_step=? WHERE owner_sub=? AND state='pending' AND expires_at>? AND ciphertext=? RETURNING owner_sub",step,sub,now,row.ciphertext).first();
}
export async function verifyRootFactor(env,sub,code,now){
  if(env.ROOT_TOTP_SECRET)return rootStep(env.ROOT_TOTP_SECRET,code,now);
  const row=await q(env,"SELECT * FROM owner_factor WHERE owner_sub=? AND state='active'",sub).first();
  if(!row)return null;
  const step=await rootStep(await open(env,sub,row),code,now);
  return step!==null&&step>row.confirmed_step?step:null;
}
