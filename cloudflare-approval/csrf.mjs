// Browser CSRF protection is independent of Safari/WebView Origin handling.
// Derive a dedicated HMAC key, rather than using the AES-GCM wrapping key directly.
import {bytes,b64,unb64,sha256} from './protocol.mjs';
export async function ownerForms(request,env,identity,now){
  const raw=unb64(env.MFA_ENCRYPTION_KEY);
  if(raw.length!==32)throw new Error('Owner form protection not configured');
  const material=await crypto.subtle.importKey('raw',raw,'HKDF',false,['deriveKey']);
  const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:bytes('perch-owner-form-v1'),info:bytes('csrf-hmac')},material,{name:'HMAC',hash:'SHA-256',length:256},false,['sign','verify']);
  const binding=await sha256(request.headers.get('Cf-Access-Jwt-Assertion')??'');
  const data=(path,id,expiry)=>bytes(JSON.stringify([env.APPROVAL_ORIGIN,identity.sub,binding,path,id,expiry]));
  return {
    async issue(path,id=''){
      const expiry=now+600000;
      return expiry+'.'+b64(await crypto.subtle.sign('HMAC',key,data(path,id,expiry)));
    },
    async verify(path,id,token){
      // Explicitly cross-site requests or a foreign origin always fail.
      // WebViews, Safari and no-referrer policy may send null or omit Origin.
      const origin=request.headers.get('Origin');
      if(request.headers.get('Sec-Fetch-Site')==='cross-site'||(origin!==null&&origin!=='null'&&origin!==env.APPROVAL_ORIGIN))return false;
      if(typeof token!=='string'||!/^\d{13}\.[A-Za-z0-9_-]{43}$/.test(token))return false;
      const [expiryText,mac]=token.split('.'), expiry=Number(expiryText);
      if(!Number.isSafeInteger(expiry)||expiry<=now||expiry>now+600000)return false;
      try{return await crypto.subtle.verify('HMAC',key,unb64(mac),data(path,id,expiry));}catch{return false;}
    }
  };
}
