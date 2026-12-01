'use strict';

// Browser helper for the isolated API's one-use challenge-response login.
// Raw passwords and PBKDF2-derived keys are never sent to the Worker.
const AUTH_ITERATIONS = 600_000;
const enc = new TextEncoder();
function b64(bytes) {
  let s = ''; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function unb64(s) {
  const v = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(v), c => c.charCodeAt(0));
}
export async function derivePasswordVerifier(password, salt) {
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name:'PBKDF2', salt, iterations:AUTH_ITERATIONS, hash:'SHA-256' }, material, 256));
}
export async function loginWithChallenge(baseUrl, username, password) {
  const challengeRes = await fetch(`${baseUrl}/api/auth/challenge`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username }), cache: 'no-store', credentials: 'omit'
  });
  if (!challengeRes.ok) throw new Error('Não foi possível iniciar a autenticação.');
  const challenge = await challengeRes.json();
  if (Number(challenge.iterations) !== AUTH_ITERATIONS) throw new Error('Parâmetros de autenticação não reconhecidos.');
  const verifier = await derivePasswordVerifier(password, unb64(challenge.salt));
  const hmacKey = await crypto.subtle.importKey('raw', verifier, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const message = `${challenge.challengeId}:${challenge.nonce}:${String(username).trim().toLowerCase()}`;
  const proof = b64(new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, enc.encode(message))));
  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, challengeId: challenge.challengeId, proof }), cache: 'no-store', credentials: 'omit'
  });
  if (!loginRes.ok) throw new Error('Credenciais inválidas ou desafio expirado.');
  return loginRes.json();
}
export async function bootstrapOwner(baseUrl, username, password, bootstrapSecret) {
  if(typeof password!=='string'||password.length<16)throw new Error('A senha inicial deve ter pelo menos 16 caracteres.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const verifier = await derivePasswordVerifier(password, salt);
  const res = await fetch(`${baseUrl}/api/auth/bootstrap`, {
    method: 'POST', headers: { 'Content-Type':'application/json', 'X-Bootstrap-Secret':bootstrapSecret },
    body: JSON.stringify({ username, salt:b64(salt), passwordVerifier:b64(verifier), iterations:AUTH_ITERATIONS }),
    cache:'no-store', credentials:'omit'
  });
  if (!res.ok) throw new Error('Provisionamento inicial recusado ou já concluído.');
  return res.json();
}
export { AUTH_ITERATIONS };
