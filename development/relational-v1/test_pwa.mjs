import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
const sw=await readFile(new URL('./admin/sw.js',import.meta.url),'utf8');
const shellSource=sw.match(/const SHELL=\[([^\]]*)\]/)?.[1]||'';const shellItems=[...shellSource.matchAll(/'([^']+)'/g)].map(x=>x[1]);assert.ok(shellItems.length>0,'static shell precache list exists');assert.equal(new Set(shellItems).size,shellItems.length,'precache list must not contain duplicate cache keys, which aborts Service Worker installation');
const store=new Map();const removed=[];let claimed=0,skipped=0;
const basic=text=>({ok:true,type:'basic',clone(){return basic(text)},async text(){return text}});
const cache={addAll:async items=>{for(const x of items)store.set(new URL(x,'https://gym.test/admin/').href,basic(`asset:${x}`))},put:async(req,res)=>store.set(typeof req==='string'?new URL(req,'https://gym.test/').href:req.url,res),match:async req=>store.get(typeof req==='string'?new URL(req,'https://gym.test/admin/').href:req.url)||null};
const caches={open:async()=>cache,keys:async()=>['agf-admin-shell-old','other-cache','agf-admin-shell-v2'],delete:async k=>{removed.push(k);return true},match:async req=>cache.match(req)};
const handlers={};const self={location:{origin:'https://gym.test',href:'https://gym.test/admin/sw.js'},clients:{claim:async()=>claimed++},skipWaiting:async()=>skipped++,addEventListener:(n,fn)=>handlers[n]=fn};
const sandbox={self,caches,URL,Response,Request,fetch:async req=>basic(`network:${req.url}`),Promise,console};vm.runInNewContext(sw,sandbox);
async function dispatch(name,event){let task;handlers[name]({...event,waitUntil:p=>task=p});if(task)await task}
await dispatch('install',{});assert.equal(skipped,1);assert.ok(store.size>=10);
await dispatch('activate',{});assert.deepEqual(removed,['agf-admin-shell-old']);assert.equal(claimed,1);
let responsePromise;handlers.fetch({request:new Request('https://gym.test/admin/admin.css'),respondWith:p=>responsePromise=p});let response=await responsePromise;assert.match(await response.text(),/^network:/);assert.ok(await cache.match('https://gym.test/admin/admin.css'));
let called=false;handlers.fetch({request:new Request('https://gym.test/api/students'),respondWith:()=>called=true});assert.equal(called,false,'API response is not service-worker cached/intercepted');
assert.match(sw,/catch\(error\)\{const cached=await cache\.match\(req\)/,'static shell explicitly falls back to cache on offline fetch');
assert.match(sw,/url\.pathname\.includes\('\/api\/'\)/);assert.match(sw,/req\.method!=='GET'/);assert.match(sw,/VERSION='agf-admin-shell-v2'/);assert.match(sw,/skipWaiting\(\)/);assert.match(sw,/clients\.claim\(\)/);
console.log(JSON.stringify({ok:true,checks:['versioned static shell precache','old shell cache cleanup and clients claim','network-first static shell populates cache','authenticated API requests bypass service worker','fallback/cache safety conditions declared; real offline execution covered by Chromium E2E']}));
