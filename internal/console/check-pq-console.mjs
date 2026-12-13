// Synthetic, network-free caller tests. Run: node internal/console/check-pq-console.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
const directory = new URL('.', import.meta.url);
const html = fs.readFileSync(new URL('console.html', directory), 'utf8');
const source = html.match(/<script>([\s\S]*?)<\/script>/)[1].replace('Auth.init();', 'globalThis.testAPI = { Sessions, E2E, Auth, Dashboard, Devices };');
const helper = fs.readFileSync(new URL('gateway-pq.js', directory), 'utf8');
const identity = { algorithm:'ed25519', public_key:Buffer.alloc(32, 1).toString('base64'), pq_algorithm:'ml-dsa-65', pq_public_key:Buffer.alloc(1952, 2).toString('base64') };
function fixture({ unsupported=false, oldIdentity=false, holdFinish=false }={}) {
 const input={ value:'' }, calls=[], storage=new Map(); let finish;
 const elements = new Map([['#msg-input', input]]);
 function element(selector) {
   if (!elements.has(selector)) elements.set(selector, {style:{},append(){}});
   return elements.get(selector);
 }
 const context=vm.createContext({ console:{log(){}}, location:{origin:'https://fixture.invalid'}, crypto:webcrypto,
  URLSearchParams, URL, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, AbortController, setTimeout, clearTimeout,
  btoa:s=>Buffer.from(s,'binary').toString('base64'), atob:s=>Buffer.from(s,'base64').toString('binary'),
  document:{querySelector:element,createElement:()=>({get innerHTML(){return this.textContent;}})}, sessionStorage:{getItem:key=>storage.get(key)??null,setItem:(key,value)=>storage.set(key,value),removeItem:key=>storage.delete(key)}, alert(){} });
 vm.runInContext(helper,context); const real=context.CommandsRelayV2;
 let disposed=0;
 context.CommandsRelayV2={...real, async generateClientEphemeral(){
  if(unsupported)throw new Error('Browser upgrade required');
  return {publicKeyRawBase64:Buffer.alloc(1184).toString('base64'),dispose(){disposed++}};
 }, async finishHandshake(args){ args.ephemeral.dispose(); if(holdFinish)await new Promise(r=>finish=r);
  return {clientToAgent:new Uint8Array(32).fill(3),agentToClient:new Uint8Array(32).fill(4),control:new Uint8Array(32).fill(5)}; }};
 vm.runInContext(source,context); vm.runInContext('switchTab = () => {};',context);
 const {Sessions:S,E2E:E,Auth:A,Dashboard,Devices}=context.testAPI;
 const originalApiFetch=A.apiFetch;
 const startStream=S._startEventStream.bind(S), poll=S._pollHandshake.bind(S);
 S._startEventStream=()=>{}; S._pollHandshake=()=>{};
 A.apiFetch=async(url,opts={})=>{calls.push({url,opts});return {ok:true,json:async()=>url.endsWith('/identity-key')?(oldIdentity?{algorithm:'ed25519',public_key:identity.public_key}:identity):{status:url.endsWith('/messages')?'forwarded_to_agent':'pending_agent_ack'}}};
 return {S,E,A,Dashboard,Devices,startStream,poll,element,context,storage,originalApiFetch,calls,input,release:()=>finish(),disposed:()=>disposed};
}
for(const options of [{unsupported:true},{oldIdentity:true}]){
 const f=fixture(options);await f.S.createFor('agent');const session=Object.values(f.S.sessions)[0];
 assert.equal(session.state.status,'error');assert(!f.calls.some(x=>x.url.includes('client-init')));
}
{
 const f=fixture();await f.S.createFor('agent');const s=Object.values(f.S.sessions)[0];
 const init=JSON.parse(f.calls.find(x=>x.url.endsWith('client-init')).opts.body);
 assert.equal(init.protocol_version,2);assert.equal(init.crypto_suite,'mlkem768-mldsa65-ed25519-aes256gcm-v2');
 assert.equal(Buffer.from(init.client_session_nonce,'base64').length,16);assert.equal(init.conversation_id,s.conversationId);
 await f.S._onHandshakeComplete(s.sessionId,{status:'ok'});
 f.input.value='Synthetic prompt';
 const send=f.S.send();f.S.switchTo('other-session');f.input.value='New draft';await send;
 assert.equal(f.input.value,'New draft');
 f.S.switchTo(s.sessionId);assert.equal(f.input.value,'');
 const sent=f.calls.find(x=>x.url.endsWith('/messages'));assert(sent.url.includes(s.sessionId));
 const frame=JSON.parse(sent.opts.body);assert.equal(frame.encrypted,true);assert.equal(frame.conversation_id,s.conversationId);
 const inner=JSON.parse(await f.E.decrypt(s.crypto.sessionKeys.clientToAgent,'client_to_agent',1,frame.nonce,frame.ciphertext,frame.tag,frame.aad));
 assert.equal(inner.conversation_id,s.conversationId);assert.equal(inner.prompt,'Synthetic prompt');
 const message='reply',aad=f.E.buildAad(s.sessionId,message,1,'agent_to_client');
 const encrypted=await f.E.encrypt(s.crypto.sessionKeys.agentToClient,'agent_to_client',1,JSON.stringify({type:'session.result',session_id:s.sessionId,message_id:message,conversation_id:s.conversationId,result:'fixture'}),aad);
 const event={...encrypted,type:'session.result',session_id:s.sessionId,message_id:message,handshake_id:s.handshakeId};
 await f.S._handleSessionEvent(s.sessionId,'',event);assert.equal(s.inSeq,1);
 await f.S._handleSessionEvent(s.sessionId,'',event);assert.equal(s.closed,true);assert.equal(s.crypto.sessionKeys,null);
}
{
 const f=fixture({holdFinish:true});await f.S.createFor('agent');const s=Object.values(f.S.sessions)[0];
 const pending=f.S._onHandshakeComplete(s.sessionId,{status:'ok'});f.S.cleanup();f.release();await pending;
 assert.equal(s.crypto.sessionKeys,null);assert.equal(s.closed,true);
}
{
  const f = fixture();
  await f.S.createFor('agent');
  const first = f.S.sessions[f.S.activeId];
  await f.S._onHandshakeComplete(first.sessionId, {status:'ok'});
  const key = first.crypto.sessionKeys.clientToAgent;
  const pending = deferred();
  const cancellations = [];
  const api = f.A.apiFetch;
  f.A.apiFetch = (url, opts) => {
    if (!url.endsWith('/cancel')) return api(url, opts);
    cancellations.push([url, opts.method]);
    return cancellations.length === 1 ? pending.promise : response(202);
  };
  const end = f.S.endActive();
  await f.S.endActive();
  assert.equal(cancellations.length, 1);
  assert(first.abort.signal.aborted && key.every(byte => byte === 0));
  await f.S.createFor('agent');
  const second = f.S.sessions[f.S.activeId];
  const ids = f.calls.filter(call => call.url.endsWith('/client-init'))
    .map(call => JSON.parse(call.opts.body).client_instance_id);
  assert.match(ids[0], /^console_[a-f0-9]{32}$/);
  assert.equal(ids[0], ids[1]);
  pending.resolve(response(503));
  await end;
  assert.equal(first.registered, true);
  assert.equal(first.state.status, 'end unconfirmed');
  assert.equal(f.S.activeId, second.sessionId);
  f.S.switchTo(first.sessionId);
  await f.S.endActive();
  assert.equal(first.state.status, 'ended');
  assert.equal(first.registered, false);
  assert.equal(second.closed, false);
  assert.equal(cancellations.length, 2);
  for (const [url, method] of cancellations) {
    assert.equal(method, 'POST');
    assert(url.endsWith('/sessions/' + first.sessionId + '/cancel'));
  }
}
console.log('Post-quantum console integration checks passed');

// Exercise the actual Auth implementation with synthetic responses only. The
// gateway rotates refresh tokens on every successful exchange and rejects reuse.
function deferred() {
 let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});
 return {promise,resolve,reject};
}
function tokens(n) { return {access_token:`access-${n}`,refresh_token:`refresh-${n}`,token_type:'Bearer',expires_in:300+n,scope:'profile email'}; }
function response(status,body={}) { return {ok:status>=200&&status<300,status,json:async()=>body}; }
function authFixture(fetch) {
 const f=fixture();f.A.apiFetch=f.originalApiFetch;f.A.tokens=tokens(0);
 f.storage.set('gw_console_auth',JSON.stringify(f.A.tokens));f.context.fetch=fetch;
 return f;
}
{
 const submitted=[];
 const f=authFixture(async(url,options)=>{
  assert(url.endsWith('/oauth/token'));submitted.push(options.body.get('refresh_token'));
  return response(200,tokens(submitted.length));
 });
 assert.equal(await f.A.refreshAccessToken(),true);
 assert.equal(await f.A.refreshAccessToken(),true);
 assert.deepEqual(submitted,['refresh-0','refresh-1']);
 assert.deepEqual(JSON.parse(f.storage.get('gw_console_auth')),tokens(2));
 assert.equal(f.A.refreshAttempt,null);
}
{
 const started=deferred(),release=deferred();let rotations=0;const retried=[];
 const f=authFixture(async(url,options)=>{
  if(url.endsWith('/oauth/token')){rotations++;started.resolve();await release.promise;return response(200,tokens(1));}
  if(options.headers.Authorization==='Bearer access-0')return response(401);
  retried.push(options.headers.Authorization);return response(200);
 });
 const requests=Array.from({length:5},(_,i)=>f.A.apiFetch(`/protected/${i}`));
 await started.promise;assert.equal(rotations,1);release.resolve();
 assert((await Promise.all(requests)).every(r=>r.status===200));
 assert.equal(rotations,1);assert.deepEqual(retried,Array(5).fill('Bearer access-1'));
}
{
 const delayed=deferred();let rotations=0;
 const f=authFixture(async(url,options)=>{
  if(url.endsWith('/oauth/token')){rotations++;return response(200,tokens(1));}
  if(options.headers.Authorization==='Bearer access-0')return url==='/slow'?delayed.promise:response(401);
  assert.equal(options.headers.Authorization,'Bearer access-1');return response(200);
 });
 const slow=f.A.apiFetch('/slow');assert.equal((await f.A.apiFetch('/fast')).status,200);
 delayed.resolve(response(401));assert.equal((await slow).status,200);assert.equal(rotations,1);
}
{
 const pending=deferred(), revocations=[];
 const f=authFixture((url,opts)=>{
  if(url.endsWith('/oauth/token')) return pending.promise;
  revocations.push({url,opts});
  return Promise.resolve(response(200));
 });
 const refreshing=f.A.refreshAccessToken();f.A.logout();
 assert.equal(f.A.tokens,null);
 assert.equal(f.storage.has('gw_console_auth'),false);
 assert.equal(revocations.length,1);
 pending.resolve(response(200,tokens(1)));
 assert.equal(await refreshing,false);assert.equal(f.A.tokens,null);
 assert.equal(f.storage.has('gw_console_auth'),false);assert.equal(f.A.refreshAttempt,null);
 assert.deepEqual(revocations.map(r=>r.opts.body.get('token')),['refresh-0','refresh-1']);
 for (const {url,opts} of revocations) {
  assert.equal(url,'https://fixture.invalid/oauth/token/revoke');
  assert.equal(opts.method,'POST');
  assert.equal(opts.body.get('token_type_hint'),'refresh_token');
  assert.equal(opts.keepalive,true);
  assert.equal(opts.redirect,'error');
 }
}
{
 const attempts=[];
 const f=authFixture(async(url,opts)=>{
  if(url.endsWith('/oauth/token')) return response(200,tokens(1));
  attempts.push(opts.body.get('token'));
  throw new Error('offline');
 });
 assert(await f.A.refreshAccessToken());
 f.A.logout();
 assert.deepEqual(attempts,['refresh-1']);
 assert.equal(f.storage.has('gw_console_auth'),false);
 assert.equal(f.context.location.href,'https://fixture.invalid/console');
}
{
 const f=fixture();
 f.context.atob=atob; // Strict browser behavior, unlike Buffer.from(..., 'base64').
 vm.runInContext('App.init = () => {};', f.context);
 const name='Zoë 🧑🏾‍💻';
 const payload=Buffer.from(JSON.stringify({name,sub:'id'})).toString('base64url');
 assert(payload.includes('-') && payload.includes('_'));
 f.A.tokens={access_token:'header.'+payload+'.signature'};
 f.A.showApp();
 assert.equal(f.element('#user-display').textContent,name);
 f.A.tokens={access_token:'bad-token'};
 f.A.showApp();
 assert.equal(f.element('#user-display').textContent,'');
}
for(const outcome of ['success','failure','network-error']) {
 const pending=deferred();
 const f=authFixture(async(url,options)=>options.body.get('grant_type')==='authorization_code'?response(200,tokens('new-login')):pending.promise);
 const refreshing=f.A.refreshAccessToken();
 // A new login retires the old refresh even when it completes with an error.
 f.storage.set('gw_console_pkce','synthetic-verifier');assert.equal(await f.A.exchangeCode('synthetic-code'),true);
 if(outcome==='network-error')pending.reject(new Error('Synthetic failure'));
 else pending.resolve(response(outcome==='success'?200:400,tokens('stale')));
 assert.equal(await refreshing,false);assert.equal(f.A.tokens.access_token,'access-new-login');
 assert.deepEqual(JSON.parse(f.storage.get('gw_console_auth')),tokens('new-login'));
 assert.equal(f.context.location.href,undefined);
}
for(const status of [200,401]) {
 const pending=deferred();let calls=0;const f=authFixture(url=>{
  if(url.endsWith('/oauth/token/revoke')) return response(200);
  calls++;return pending.promise;
 });
 const request=f.A.apiFetch('/protected');f.A.logout();pending.resolve(response(status));
 await assert.rejects(request,error=>error.name==='AbortError');assert.equal(calls,1);
 assert.equal(f.A.tokens,null);
}
{
 const pending=deferred(), revoked=[];
 const f=authFixture((url,opts)=>{
  if(url.endsWith('/oauth/token')) return pending.promise;
  revoked.push(opts.body.get('token'));
  return response(200);
 });
 f.storage.set('gw_console_pkce','synthetic-verifier');const login=f.A.exchangeCode('synthetic-code');
 f.A.logout();pending.resolve(response(200,tokens('stale-login')));
 assert.equal(await login,false);assert.equal(f.A.tokens,null);assert.equal(f.storage.has('gw_console_auth'),false);
 assert.deepEqual(revoked,['refresh-0','refresh-stale-login']);
}
for(const reply of [response(400),response(200,{access_token:'missing-rotated-refresh'})]) {
 const f=authFixture(async()=>reply);let disposed=false;const key=new Uint8Array(32).fill(7);
 f.S.sessions.synthetic={crypto:{ephemeral:{dispose(){disposed=true;}},sessionKeys:{key}},abort:new AbortController()};
 assert.equal(await f.A.refreshAccessToken(),false);assert.equal(f.A.tokens,null);
 assert.equal(f.storage.has('gw_console_auth'),false);assert.equal(f.context.location.href,'https://fixture.invalid/console');
 assert.equal(Object.keys(f.S.sessions).length,0);assert.equal(disposed,true);assert(key.every(byte=>byte===0));
}
console.log('Console OAuth rotation and session lifecycle checks passed');

// An ACK can commit before client-init returns. Old responses contain only
// status and client fields. Use the full GET response exactly once in that case.
for (const missing of [undefined, null, '', '  ', false, 17, 'complete']) {
  const complete = missing === 'complete';
  const f = fixture();
  const ack = {status:'agent_acknowledged', protocol_version:2, crypto_suite:f.context.CommandsRelayV2.suite,
    agent_kem_ciphertext:'fixture', agent_identity_signature:'fixture',
    agent_pq_identity_signature:'fixture', transcript_hash:'fixture'};
  let gets = 0, verifies = 0, pending;
  const real = f.context.CommandsRelayV2;
  f.context.CommandsRelayV2 = { ...real, async finishHandshake(args) {
    verifies++;
    assert.equal(args.ack.agent_kem_ciphertext, 'fixture');
    return real.finishHandshake(args);
  }};
  f.S._pollHandshake = (...args) => pending = f.poll(...args);
  f.A.apiFetch = async url => {
    if (url.endsWith('/identity-key')) return response(200, identity);
    if (url.endsWith('/client-init')) return response(202, complete ? ack :
      {...ack, agent_kem_ciphertext:missing});
    gets++;
    return response(200, ack);
  };
  await f.S.createFor('agent');
  await pending;
  const s = f.S.sessions[f.S.activeId];
  assert.equal(s.state.status, 'agent_acknowledged');
  assert(s.crypto.sessionKeys);
  assert.equal(gets, complete ? 0 : 1);
  assert.equal(verifies, 1);
}

for (const phase of ['init', 'poll']) {
  for (const status of ['cancelled','agent_error','handshake_failed']) {
    const f = fixture();
    const terminal = {status, last_error: 'Agent refused this handshake'};
    let attempts = 0;
    f.A.apiFetch = async url => {
      if (url.endsWith('/identity-key')) return response(200, identity);
      if (url.endsWith('/client-init')) return response(202, phase === 'init' ? terminal : {status:'pending_agent_ack'});
      attempts++;
      return response(200, terminal);
    };
    await f.S.createFor('agent');
    const sess = f.S.sessions[f.S.activeId];
    if (phase === 'poll') await f.poll(sess.sessionId, true);
    assert.equal(attempts, phase === 'init' ? 0 : 1);
    assert(sess.closed && sess.abort.signal.aborted && f.disposed() === 1);
    if (status === 'cancelled') assert.equal(sess.registered, false);
    assert.match(sess.messages.at(-1).text, status === 'cancelled' ? /cancelled/ : /Agent refused/);
  }
}

async function connected() {
  const f = fixture();
  await f.S.createFor('agent');
  const s = f.S.sessions[f.S.activeId];
  await f.S._onHandshakeComplete(s.sessionId, {status:'ok'});
  return {...f, s};
}

async function reply(f, id) {
  const {s,S,E} = f;
  const seq = s.inSeq + 1;
  const inner = {type:'session.result',session_id:s.sessionId,conversation_id:s.conversationId,message_id:id,result:'done'};
  const aad = E.buildAad(s.sessionId,id,seq,'agent_to_client');
  const encrypted = await E.encrypt(s.crypto.sessionKeys.agentToClient,'agent_to_client',seq,JSON.stringify(inner),aad);
  await S._handleSessionEvent(s.sessionId,'',{...encrypted,type:inner.type,session_id:s.sessionId,message_id:id});
}

// A 202 can mean the relay is unsure whether a write reached the agent.
// A reply with another message ID cannot resolve it. No automatic resends.
for (const outcome of ['unconfirmed', 'network', 'duplicate', 'reply-before-http']) {
  const f = await connected();
  let requests = 0, id;
  f.A.apiFetch = async (url, options) => {
    requests++;
    id = JSON.parse(options.body).message_id;
    if (outcome === 'duplicate') return response(409,{error:'duplicate_request'});
    if (outcome === 'network') throw new Error('Dropped connection');
    if (outcome === 'reply-before-http') await reply(f,id);
    return response(202,{status:'delivery_unconfirmed'});
  };
  f.input.value = 'Synthetic question';
  await f.S.send();
  if (outcome !== 'reply-before-http') {
    assert.equal(f.s.state.status, 'delivery_unconfirmed');
    assert.equal(f.s.messages.at(-1).type,'unconfirmed');
    assert.match(f.element('#chat-messages').innerHTML,/Delivery unconfirmed/);
    assert(f.element('#msg-send').disabled);
    assert.equal(f.input.value, 'Synthetic question');
    f.input.value = 'Do not send this automatically';
    await f.S.send();
    await reply(f, 'unrelated');
    assert.equal(f.s.state.status, 'delivery_unconfirmed');
    await reply(f, id);
    assert.equal(f.input.value, 'Do not send this automatically');
  }
  assert.equal(f.s.state.status, 'agent_acknowledged');
  assert.equal(f.s.messages.find(m => m.messageId === id).type,'sent');
  assert.equal(requests, 1);
  assert.equal(f.s.outSeq, 1);
}
for (const [status,error] of [[429,'session_rate_limited'],[503,'agent_unavailable'],[503,'device_ownership_unavailable']]) {
  const f = await connected();
  f.input.value = 'Original draft';
  await f.S.createFor('agent2');
  const second = f.S.sessions[f.S.activeId];
  await f.S._onHandshakeComplete(second.sessionId, {status:'ok'});
  assert.equal(f.input.value, '');
  f.input.value = 'Another draft';
  f.S.switchTo(f.s.sessionId);
  assert.equal(f.input.value, 'Original draft');
  f.A.apiFetch = async () => response(status, {error});
  const send = f.S.send();
  f.S.switchTo(second.sessionId);
  await send;
  assert.equal(f.input.value, 'Another draft');
  assert.equal(f.s.closed, true);
  assert.equal(f.s.crypto.sessionKeys, null);
  f.S.switchTo(f.s.sessionId);
  assert.equal(f.input.value, 'Original draft');
  assert(f.input.readOnly && f.element('#msg-send').disabled);
  assert.equal(f.element('#chat-input').style.display, 'flex');
  assert(f.element('#chat-messages').innerHTML.includes('HTTP ' + status));
  f.S.cleanup();
  assert.equal(f.input.value, '');
}
{
  const f = await connected();
  f.input.value = 'Message A';
  const send = f.S.send();
  f.input.value = 'Updated draft while encrypting';
  await send;
  assert.equal(f.input.value,'Updated draft while encrypting');
}

{
  const f = await connected();
  f.A.apiFetch = async () => response(202, {status:'forwarded_to_agent'});
  f.input.value = 'Run again';
  const send = f.S.send();
  f.S.editDraft(f.input.value = '');
  f.S.editDraft(f.input.value = 'Run again');
  await send;
  assert.equal(f.s.messages.at(-1).type, 'sent');
  assert.equal(f.input.value, 'Run again');
}

function events(...chunks) {
  let cancelled = false;
  const body = new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
    },
    cancel() { cancelled = true; },
  });
  return {ok:true, status:200, body, cancelled:() => cancelled};
}
for (const reason of [401,403,404,409,':authorization_revoked\n\n',': session_cancelled\r\n\r\n','x'.repeat(2100001)]) {
  const f = await connected();
  let attempts = 0;
  const key = f.s.crypto.sessionKeys.clientToAgent;
  const r = typeof reason === 'number' ? response(reason) : events(reason);
  f.A.apiFetch = async () => {
    attempts++;
    if (attempts > 1) f.S.cleanup();
    return r;
  };
  await f.startStream(f.s.sessionId);
  assert.equal(attempts,1);
  assert.equal(f.s.crypto.sessionKeys,null);
  assert(f.s.abort.signal.aborted && key.every(x=>x===0));
  if (r.body) assert(r.cancelled());
  assert(f.element('#msg-send').disabled);
}
{
  const f = await connected();
  let attempts = 0;
  f.context.setTimeout = callback => callback();
  f.A.apiFetch = async (url,options) => {
    attempts++;
    if (attempts === 1) return response(503);
    if (attempts === 2) {
      const body = new ReadableStream({start(c){
        c.enqueue(new TextEncoder().encode('id: 41\ndata: {"session_id":"' + f.s.sessionId + '"}\n\n'));
        c.close();
      }});
      return {status:200,ok:true,body};
    }
    if (attempts === 3) f.resumeID = options.headers['Last-Event-ID'];
    return response(404);
  };
  await f.startStream(f.s.sessionId);
  assert.equal(attempts,3);
  assert.equal(f.resumeID,'41');
}
{
  const f = await connected();
  let attempts = 0;
  const delays = [];
  f.context.setTimeout = (callback, delay) => { delays.push(delay); callback(); };
  f.A.apiFetch = async () => {
    if (++attempts > 6) f.S.cleanup();
    return response(503);
  };
  await f.startStream(f.s.sessionId);
  assert.equal(attempts,5);
  assert.deepEqual(delays, [1000,2000,4000,8000]);
  assert(f.s.abort.signal.aborted && !f.s.crypto.sessionKeys);
  assert.match(f.s.messages.at(-1).text,/stopped responding/);
}
{
  const f = fixture();
  const r = events('data: ' + 'd'.repeat(2100001));
  f.A.apiFetch = async () => r;
  await f.Devices._runSSE(new AbortController().signal);
  assert(r.cancelled());
  assert.match(f.element('#devices-sse-status').textContent,/exceeds size limit/);
}
{
  const f = fixture();
  let requests = 0;
  f.A.apiFetch = async url => {
    requests++;
    if (url.endsWith('/health')) return response(200,{status:'ok',state_backend:'memory',devices:2,sessions:1,grants:0,routes:3});
    assert(url.endsWith('/usage'));
    return response(200,{totalDevices:2,devicesActive:0,messagesToday:4,totalMessages:19});
  };
  await f.Dashboard.refresh();
  const grid = f.element('#stats-grid'), info = f.element('#config-info');
  assert.equal(requests,2);
  assert.match(grid.innerHTML,/My devices/);
  assert.match(grid.innerHTML,/My sessions/);
  assert.match(grid.innerHTML,/>0</);
  assert.match(grid.innerHTML,/Messages today/);
  assert(!grid.innerHTML.includes('Tunnels'));
  assert.match(info.textContent,/memory/);
  f.A.apiFetch = async url => {
    assert(url.endsWith('/health'));
    return response(200,{status:'ok',state_backend:'redis',devices:0,tunnels:3});
  };
  await f.Dashboard.refresh();
  assert.match(grid.innerHTML,/Tunnels/);
  assert(!grid.innerHTML.includes('>-<'));
  f.A.apiFetch = async () => response(503,{error:'unavailable'});
  await f.Dashboard.refresh();
  assert.match(info.textContent,/unavailable/);
  assert(!grid.innerHTML.includes('Tunnels'));
}
{
  let healthRequests = 0, rotations = 0;
  const f = authFixture(async (url, options) => {
    if (url.endsWith('/oauth/token')) {
      rotations++;
      return response(200,tokens(1));
    }
    const expired = options.headers.Authorization === 'Bearer access-0';
    if (url.endsWith('/health')) {
      healthRequests++;
      return response(200, expired ? {status:'ok'} : {status:'ok',state_backend:'redis',devices:2,tunnels:4});
    }
    assert(url.endsWith('/usage'));
    return expired ? response(401) : response(200,{totalDevices:1});
  });
  await f.Dashboard.refresh();
  assert.equal(rotations,1);
  assert.equal(healthRequests,2);
  assert.match(f.element('#stats-grid').innerHTML,/Tunnels/);
  assert.match(f.element('#config-info').textContent,/redis/);
}
console.log('Fast ACK, delivery, drafts, stream lifecycle and dashboard checks passed.');
