'use strict';

// Standard PBKDF2-SHA256 (Web Crypto) runs in the browser, while all login
// material travels only over HTTPS. No custom challenge/proof protocol.
const AUTH_ITERATIONS = 600_000;
const enc = new TextEncoder();
function b64(bytes) {
  let s = ''; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function unb64(s) {
  let v=String(s||'').replace(/-/g,'+').replace(/_/g,'/'); while(v.length%4)v+='=';
  return Uint8Array.from(atob(v),c=>c.charCodeAt(0));
}
export async function derivePasswordVerifier(password, salt) {
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name:'PBKDF2', salt, iterations:AUTH_ITERATIONS, hash:'SHA-256' }, material, 256));
}
export async function loginWithPassword(baseUrl, username, password) {
  const url = new URL(baseUrl, globalThis.location?.href || 'https://localhost/');
  if (url.protocol !== 'https:' && !(['localhost','127.0.0.1'].includes(url.hostname) && url.protocol === 'http:')) throw new Error('A autenticação exige HTTPS.');
  const initRes=await fetch(`${url.origin}/api/auth/salt`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username}),cache:'no-store',credentials:'omit'});
  if(!initRes.ok)throw new Error('Não foi possível iniciar a autenticação segura.');
  const params=await initRes.json(),salt=unb64(params.salt);
  if(salt.length!==16||Number(params.iterations)!==AUTH_ITERATIONS)throw new Error('Parâmetros de autenticação não reconhecidos.');
  const verifier=await derivePasswordVerifier(password,salt);
  const payload={username,salt:b64(salt),passwordVerifier:b64(verifier),iterations:AUTH_ITERATIONS};
  if(params.legacyLogin===true)payload.password=password;
  const loginRes = await fetch(`${url.origin}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload), cache: 'no-store', credentials: 'omit'
  });
  if (!loginRes.ok) throw new Error('Credenciais inválidas ou acesso temporariamente limitado.');
  return loginRes.json();
}
export async function bootstrapOwner(baseUrl, username, password, bootstrapSecret) {
  if(typeof password!=='string'||password.length<16)throw new Error('A senha inicial deve ter pelo menos 16 caracteres.');
  const url = new URL(baseUrl, globalThis.location?.href || 'https://localhost/');
  if (url.protocol !== 'https:' && !(['localhost','127.0.0.1'].includes(url.hostname) && url.protocol === 'http:')) throw new Error('O provisionamento exige HTTPS.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const verifier = await derivePasswordVerifier(password, salt);
  const res = await fetch(`${url.origin}/api/auth/bootstrap`, {
    method: 'POST', headers: { 'Content-Type':'application/json', 'X-Bootstrap-Secret':bootstrapSecret },
    body: JSON.stringify({ username, salt:b64(salt), passwordVerifier:b64(verifier), iterations:AUTH_ITERATIONS }),
    cache:'no-store', credentials:'omit'
  });
  if (!res.ok) throw new Error('Provisionamento inicial recusado ou já concluído.');
  return res.json();
}
export { AUTH_ITERATIONS };
