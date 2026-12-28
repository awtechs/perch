// Shared wire contract; the private signing key lives only in the approval authority.
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', {fatal:true,ignoreBOM:false});
export const bytes = value => encoder.encode(value);
export const b64 = value => btoa(String.fromCharCode(...new Uint8Array(value))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
export function unb64(value) {
  if(typeof value!=='string'||! /^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid base64url');
  const raw=atob(value.replaceAll('-','+').replaceAll('_','/'));
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
export const sha256 = async value => b64(await crypto.subtle.digest('SHA-256',bytes(value)));
export const safeId = value => typeof value==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/.test(value);
export const jobId = value => typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
export function validCwd(value) {
  return typeof value==='string'&&value.length<=4096&&value.startsWith('/')&&
    !/[\x00-\x1f\x7f]/.test(value)&&(value==='/'||!value.endsWith('/'))&&
    !value.includes('//')&&!value.split('/').some(part=>part==='.'||part==='..');
}
export function validCommand(value) {
  return typeof value==='string'&&value.trim().length>0&&bytes(value).length<=8192&&!/[\x00-\x08\x0b-\x1f\x7f]/.test(value);
}
export function validTarget(value) {
  return value&&safeId(value.id)&&safeId(value.node)&&typeof value.label==='string'&&value.label.length>0&&value.label.length<=120&&
    Number.isSafeInteger(value.uid)&&value.uid>=0&&value.uid<=2147483647&&
    ((value.mode==='root'&&value.uid===0)||(value.mode==='operator'&&value.uid>0));
}
function validTicket(t) {
  return t&&t.version===1&&jobId(t.id)&&safeId(t.client)&&validTarget(t.target)&&validCommand(t.command)&&validCwd(t.cwd)&&
    Number.isInteger(t.timeout)&&t.timeout>=1&&t.timeout<=300&&Number.isSafeInteger(t.approvedAt)&&
    Number.isSafeInteger(t.claimedAt)&&Number.isSafeInteger(t.expiresAt)&&t.approvedAt<=t.claimedAt&&
    t.claimedAt<t.expiresAt&&t.expiresAt-t.claimedAt<=60000&&t.claimedAt-t.approvedAt<=600000;
}
export async function signTicket(ticket, privateJwk) {
  if(!validTicket(ticket)) throw new Error('Invalid approval ticket');
  const key=await crypto.subtle.importKey('jwk',privateJwk,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
  const data=bytes(JSON.stringify(ticket));
  const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,data);
  return {payload:b64(data),signature:b64(signature)};
}
export async function verifyTicket(envelope, publicJwk, expected, now=Date.now()) {
  if(!envelope||typeof envelope.payload!=='string'||envelope.payload.length>40000||typeof envelope.signature!=='string'||envelope.signature.length!==86) throw new Error('Invalid signed approval');
  if(!validTarget(expected)||publicJwk.d) throw new Error('Invalid execution target or verification key');
  const data=unb64(envelope.payload), sig=unb64(envelope.signature);
  const key=await crypto.subtle.importKey('jwk',publicJwk,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,sig,data)) throw new Error('Invalid approval signature');
  const ticket=JSON.parse(decoder.decode(data));
  if(!validTicket(ticket)||ticket.claimedAt>now+5000||ticket.expiresAt<=now||
    ['id','node','mode','uid','label'].some(field=>ticket.target[field]!==expected[field])) throw new Error('Approval expired or bound to a different target');
  return ticket;
}
