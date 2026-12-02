'use strict';

// Conventional password login over HTTPS. This deliberately does not expose a
// reusable challenge/proof that would permit offline password guessing.
const AUTH_ITERATIONS = 600_000;
const enc = new TextEncoder();
function b64(bytes) {
  let s = ''; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
export async function derivePasswordVerifier(password, salt) {
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name:'PBKDF2', salt, iterations:AUTH_ITERATIONS, hash:'SHA-256' }, material, 256));
}
export async function loginWithPassword(baseUrl, username, password) {
  const url = new URL(baseUrl, globalThis.location?.href || 'https://localhost/');
  if (url.protocol !== 'https:' && !(['localhost','127.0.0.1'].includes(url.hostname) && url.protocol === 'http:')) {
    throw new Error('A autenticação exige HTTPS.');
  }
  const loginRes = await fetch(`${url.origin}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }), cache: 'no-store', credentials: 'omit'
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
