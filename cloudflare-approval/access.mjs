import {bytes,unb64,sha256} from './protocol.mjs';
const parse = data => JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:false}).decode(unb64(data)));
export async function ownerIdentity(request,env,fetcher=fetch,now=Date.now()) {
  const jwt=request.headers.get('Cf-Access-Jwt-Assertion');
  if(!jwt||jwt.length>16000) throw new Error('Owner authentication required');
  const issuer=env.ACCESS_ISSUER;
  if(typeof issuer!=='string'||!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)||!env.ACCESS_AUDIENCE||!env.OWNER_EMAIL||!env.OWNER_SUB) throw new Error('Owner authentication not configured');
  const parts=jwt.split('.');
  if(parts.length!==3)throw new Error('Invalid Access token');
  const header=parse(parts[0]), payload=parse(parts[1]);
  if(header.alg!=='RS256'||typeof header.kid!=='string'||header.kid.length>128)throw new Error('Invalid Access signing algorithm');
  const response=await fetcher(issuer+'/cdn-cgi/access/certs',{redirect:'error'});
  if(!response.ok)throw new Error('Access keys unavailable');
  const jwks=await response.json();
  const jwk=jwks.keys?.find(key=>key.kid===header.kid&&key.kty==='RSA');
  if(!jwk)throw new Error('Unknown Access key');
  const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,unb64(parts[2]),bytes(parts[0]+'.'+parts[1])))throw new Error('Invalid Access signature');
  const n=Math.floor(now/1000);
  if(payload.iss!==issuer||payload.type!=='app'||!Array.isArray(payload.aud)||!payload.aud.includes(env.ACCESS_AUDIENCE)||
    !Number.isInteger(payload.exp)||payload.exp<=n||!Number.isInteger(payload.iat)||payload.iat>n+30||
    (payload.nbf!==undefined&&(!Number.isInteger(payload.nbf)||payload.nbf>n))||
    payload.sub!==env.OWNER_SUB||typeof payload.email!=='string'||payload.email.toLowerCase()!==env.OWNER_EMAIL.toLowerCase())throw new Error('Access identity not authorised');
  return {sub:payload.sub,email:payload.email};
}
export async function verifyBearer(request, expected) {
  const value=request.headers.get('Authorization')?.match(/^Bearer ([A-Za-z0-9_-]{43,128})$/)?.[1];
  if(!value||typeof expected!=='string'||! /^[A-Za-z0-9_-]{43}$/.test(expected))return false;
  const actual=await sha256(value);
  let diff=0;for(let n=0;n<43;n++)diff|=actual.charCodeAt(n)^expected.charCodeAt(n);
  return diff===0;
}
function base32(value) {
  if(typeof value!=='string'||! /^[A-Z2-7]{32}$/.test(value))throw new Error('Root factor not configured');
  let buffer=0,bits=0;const out=[];
  for(const c of value){buffer=(buffer<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);bits+=5;if(bits>=8){bits-=8;out.push((buffer>>bits)&255);}}
  return Uint8Array.from(out);
}
export async function rootStep(secret,code,now=Date.now()) {
  if(typeof code!=='string'||! /^\d{6}$/.test(code))return null;
  const key=await crypto.subtle.importKey('raw',base32(secret),{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const current=Math.floor(now/30000);
  // Current and previous step only. The accepted step is consumed atomically in D1.
  for(const step of [current,current-1]){
    const counter=new ArrayBuffer(8);new DataView(counter).setBigUint64(0,BigInt(step));
    const mac=new Uint8Array(await crypto.subtle.sign('HMAC',key,counter)),offset=mac.at(-1)&15;
    const n=((mac[offset]&127)<<24)|(mac[offset+1]<<16)|(mac[offset+2]<<8)|mac[offset+3];
    const expected=String(n%1000000).padStart(6,'0');
    let diff=0;for(let i=0;i<6;i++)diff|=code.charCodeAt(i)^expected.charCodeAt(i);
    if(!diff)return step;
  }
  return null;
}
