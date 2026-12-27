'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const { EventEmitter } = require('node:events');
class FakeAdapter extends EventEmitter {
    constructor() { super(); this.namespace='bticino-c300x.0'; this.writes=[]; this.log={warn:()=>{}}; }
    async setStateAsync(id,val,ack) { this.writes.push({id,val,ack}); }
}
const old=Module._load;
Module._load=function(name,...args){ return name==='@iobroker/adapter-core'?{Adapter:FakeAdapter}:old.call(this,name,...args); };
const create=require('../main');
Module._load=old;

test('native ring states and connection state', async()=>{
    const a=create();
    await a.handle({event:'ready'});
    await a.handle({event:'state',part:'status/online',value:true});
    await a.handle({event:'state',part:'ring/active',value:true});
    await a.handle({event:'state',part:'ring/last_ms',value:123});
    assert.ok(a.writes.some(x=>x.id==='info.connection' && x.val===true));
    assert.ok(a.writes.some(x=>x.id==='ring.active' && x.val===true));
    assert.ok(a.writes.some(x=>x.id==='ring.last' && x.val===123));
    await a.handle({event:'state',part:'status/online',value:false});
    assert.equal(a.writes.at(-1).val,false);
});
test('only fresh authorized state writes generate one internal unlock message', async()=>{
    const a=create(); a.context={...a.context,enabled:true,ready:true,online:true,acceptAfter:Date.now()-1};
    a.secret='ab'.repeat(32); const writes=[]; a.child={stdin:{write:v=>writes.push(JSON.parse(v))}};
    await a.command(`${a.namespace}.door.open`,{val:true,ack:true,ts:Date.now()});
    assert.equal(writes.length,0);
    const state={val:true,ack:false,ts:Date.now()};
    await a.command(`${a.namespace}.door.open`,state);
    await a.command(`${a.namespace}.door.open`,state);
    assert.equal(writes.length,1);
    assert.equal(writes[0].action,'unlock');
    await a.handle({event:'state',part:'unlock/result',value:{id:writes[0].request.id,status:'accepted'}});
    assert.equal(a.context.pending,null);
    assert.ok(a.writes.some(x=>x.id==='door.result'&&x.val==='accepted'));
});

test('unload calls controller callback even when state database never answers', async () => {
    const a=create();
    a.setStateAsync=()=>new Promise(()=>{});
    let n=0;
    await new Promise(resolve=>a.stop(()=>{ n++; resolve(); }));
    assert.equal(n,1);
    assert.equal(a.context.stopping,true);
});
test('unload sends a stop message and closes after child close', async () => {
    const a=create();
    const child=new EventEmitter();
    child.exitCode=null; child.signalCode=null;
    const sent=[];
    child.stdin={end: s=>{sent.push(JSON.parse(s)); child.exitCode=0; queueMicrotask(()=>child.emit('close',0,null));}};
    child.kill=()=>{throw new Error('unexpected kill');};
    a.child=child;
    await new Promise(resolve=>a.stop(resolve));
    assert.deepEqual(sent,[{action:'stop'}]);
    assert.ok(a.writes.some(x=>x.id==='door.enabled'&&x.val===false));
});

test('learning allows passive command only, lock remains blocked', async () => {
    const a=create(); a.context={...a.context,learnEnabled:true,enabled:true,ready:true,online:true,acceptAfter:Date.now()-1};
    const sent=[]; a.child={stdin:{write:v=>sent.push(JSON.parse(v))}};
    const state={val:true,ack:false,ts:Date.now()};
    await a.command(`${a.namespace}.door.open`,state);
    await a.command(`${a.namespace}.learn.start`, state);
    assert.deepEqual(sent,[]); // even misconfigured enable toggles are blocked
    a.context.enabled=false; a.context.lastLearnTs=0;
    await a.command(`${a.namespace}.learn.start`,state);
    assert.deepEqual(sent,[{action:'learn_start'}]);
    await a.command(`${a.namespace}.learn.start`,state);
    assert.equal(sent.length,1);
    await a.handle({event:'state',part:'status/unlock_enabled',value:true});
    assert.equal(a.writes.at(-1).val,false);
});
test('learning drops raw unapproved fields and validates candidates', async () => {
    const a=create(); a.context.learnEnabled=true;
    await a.handle({event:'state',part:'learn/candidates',value:[{address:'20',type:'A',seen_open:true,secret:'never_forward'}]});
    const v=a.writes.at(-1).val;
    assert.deepEqual(JSON.parse(v),[{address:'20',type:'A',seen_open:true,seen_release:false}]);
    const n=a.writes.length;
    await a.handle({event:'state',part:'learn/candidates',value:[{address:'1234567',type:'A'}]});
    assert.equal(a.writes.length,n);
});
test('learning ignores stale, acknowledged or disabled buttons', async () => {
    const a=create(); a.context={...a.context,learnEnabled:true,ready:true,online:true,acceptAfter:Date.now()-1};
    const sent=[]; a.child={stdin:{write:v=>sent.push(JSON.parse(v))}};
    const id=`${a.namespace}.learn.start`;
    await a.command(id,{val:true,ack:true,ts:Date.now()});
    await a.command(id,{val:true,ack:false,ts:Date.now()-20000});
    a.context.learnEnabled=false;
    await a.command(id,{val:true,ack:false,ts:Date.now()});
    assert.equal(sent.length,0);
});

test('hybridCloud requires cloud permission and connection, independent of local monitor', async()=>{
    const a=create(); a.context={...a.context,mode:'hybridCloud',enabled:true,ready:true,online:true,acceptAfter:Date.now()-1};
    const sent=[]; a.secret='ab'.repeat(32); a.child={stdin:{write:v=>sent.push(JSON.parse(v))}};
    const state=()=>({val:true,ack:false,ts:Date.now()});
    await a.command(`${a.namespace}.door.open`,state());
    assert.equal(sent.length,0);
    await a.handle({event:'state',part:'status/local_online',value:true});
    await a.handle({event:'state',part:'status/unlock_enabled',value:false});
    await a.command(`${a.namespace}.door.open`,state());
    assert.equal(sent.length,0);
    await a.handle({event:'state',part:'status/cloud_online',value:true});
    await a.handle({event:'state',part:'status/unlock_enabled',value:true});
    await a.handle({event:'state',part:'status/local_online',value:false});
    assert.equal(a.context.doorAllowed,true);
    await a.command(`${a.namespace}.door.open`,state());
    assert.equal(sent.length,1);
    await a.handle({event:'state',part:'unlock/result',value:{id:sent[0].request.id,status:'accepted'}});
    await a.handle({event:'state',part:'status/cloud_online',value:false});
    assert.equal(a.context.doorAllowed,false);
    await a.command(`${a.namespace}.door.open`,state());
    assert.equal(sent.length,1);
});
test('legacy hybrid never opens, even if stale permission flags exist', async()=>{
    const a=create(); a.context={...a.context,mode:'hybrid',enabled:true,ready:true,online:true,localOnline:true,cloudOnline:true,doorAllowed:true,acceptAfter:Date.now()-1};
    const sent=[]; a.child={stdin:{write:v=>sent.push(v)}};
    await a.command(`${a.namespace}.door.open`,{val:true,ack:false,ts:Date.now()});
    assert.equal(sent.length,0);
});
test('local learning uses passive buttons and rejects unlock', async()=>{
    const a=create(); a.context={...a.context,mode:'local',learnEnabled:true,ready:true,online:true,localOnline:true,acceptAfter:Date.now()-1};
    const sent=[]; a.child={stdin:{write:v=>sent.push(JSON.parse(v))}};
    const command={val:true,ack:false,ts:Date.now()};
    await a.command(`${a.namespace}.local.learnDoor`,command);
    await a.command(`${a.namespace}.local.learnDoor`,command);
    await a.command(`${a.namespace}.door.open`,command);
    assert.deepEqual(sent,[{action:'local_learn',kind:'door'}]);
});
test('local probe diagnostics are allowlisted and counts bounded',async()=>{
    const a=create();
    await a.handle({event:'state',part:'local/sample_diagnostic',value:'no_door_frames'});
    await a.handle({event:'state',part:'local/sample_frames',value:0});
    await a.handle({event:'state',part:'local/sample_matches',value:1});
    const n=a.writes.length;
    await a.handle({event:'state',part:'local/sample_diagnostic',value:'untrusted raw message'});
    await a.handle({event:'state',part:'local/sample_frames',value:101});
    await a.handle({event:'state',part:'local/sample_matches',value:3});
    assert.equal(a.writes.length,n);
    assert.deepEqual(a.writes.map(x=>[x.id,x.val]),[['local.sampleDiagnostic','no_door_frames'],['local.sampleFrames',0],['local.sampleMatches',1]]);
});
