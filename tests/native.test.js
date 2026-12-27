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

test('adding apartment signal variant is passive and counts are bounded', async()=>{
    const a=create(); a.context={...a.context,mode:'hybridCloud',learnEnabled:true,ready:true,online:true,localOnline:true,acceptAfter:Date.now()-1};
    const sent=[]; a.child={stdin:{write:v=>sent.push(JSON.parse(v))}};
    const command={val:true,ack:false,ts:Date.now()};
    await a.command(`${a.namespace}.local.addApartmentVariant`,command);
    await a.command(`${a.namespace}.local.addApartmentVariant`,command);
    await a.command(`${a.namespace}.door.open`,command);
    assert.deepEqual(sent,[{action:'local_learn',kind:'apartment_variant'}]);
    await a.handle({event:'state',part:'local/apartment_signature_count',value:2});
    await a.handle({event:'state',part:'local/sample_ignored',value:6});
    await a.handle({event:'state',part:'local/learn_kind',value:'apartment_variant'});
    const n=a.writes.length;
    await a.handle({event:'state',part:'local/apartment_signature_count',value:5});
    await a.handle({event:'state',part:'local/sample_ignored',value:101});
    assert.equal(a.writes.length,n);
    assert.deepEqual(a.writes.slice(-3).map(x=>[x.id,x.val]),[['local.apartmentSignatureCount',2],['local.sampleIgnored',6],['local.learnKind','apartment_variant']]);
});

test('mode notifications are read-only, allowlisted and invalidated on local disconnect', async()=>{
    const a=create();
    const update=async(part,value)=>a.handle({event:'state',part,value});
    await a.resetModeStates();
    assert.deepEqual(a.writes.map(x=>[x.id,x.val,x.ack]), [
        ['settings.studioMode','unknown',true],['settings.silentMode','unknown',true],['settings.answeringMachine','unknown',true]
    ]);
    await update('settings/studio_mode','on');
    assert.equal(a.writes.length,3);
    await update('status/local_online',true);
    for(const [part,id] of [['settings/studio_mode','settings.studioMode'],['settings/silent_mode','settings.silentMode'],['settings/answering_machine','settings.answeringMachine']]){
        for(const value of ['on','off']){
            await update(part,value);
            assert.deepEqual(a.writes.at(-1),{id,val:value,ack:true});
        }
    }
    const n=a.writes.length;
    await update('settings/studio_mode',true);
    await update('settings/silent_mode','raw invalid');
    assert.equal(a.writes.length,n);
    const sent=[]; a.child={stdin:{write:v=>sent.push(v)}};
    await a.command(a.namespace+'.settings.studioMode',{val:'on',ack:false,ts:Date.now()});
    await a.command(a.namespace+'.settings.silentMode',{val:true,ack:false,ts:Date.now()});
    assert.equal(sent.length,0);
    await update('status/local_online',false);
    for(const id of ['settings.studioMode','settings.silentMode']){
        assert.deepEqual(a.writes.filter(x=>x.id===id).at(-1),{id,val:'unknown',ack:true});
    }
});
test('settings object definitions are read-only and unknown by default',()=>{
    const d=require('../io-package.json');
    for(const id of ['settings.studioMode','settings.silentMode']){
        const obj=d.instanceObjects.find(x=>x._id===id);
        assert.equal(obj.common.write,false);
        assert.equal(obj.common.read,true);
        assert.equal(obj.common.def,'unknown');
    }
});

test('answering machine: opt-in, explicit fresh buttons, signed separate action, no optimistic status', async()=>{
    const a=create(); a.context={...a.context,mode:'hybridCloud',answeringEnabled:true,ready:true,online:true,cloudOnline:true,localOnline:true,acceptAfter:Date.now()-1};
    a.secret='ab'.repeat(32); const sent=[]; a.child={stdin:{write:v=>sent.push(JSON.parse(v))}};
    const state={val:true,ack:false,ts:Date.now()};
    await a.command(a.namespace+'.settings.answeringMachineOn',{...state,ack:true});
    await a.command(a.namespace+'.settings.answeringMachineOff',{...state,ts:state.ts-20000});
    assert.equal(sent.length,0);
    await a.command(a.namespace+'.settings.answeringMachineOff',state);
    await a.command(a.namespace+'.settings.answeringMachineOn',state);
    assert.equal(sent.length,1);
    assert.equal(sent[0].action,'answering_machine');
    assert.equal(sent[0].request.lock,'off');
    const req=sent[0].request;
    const {signedRequest}=require('../lib/safety');
    assert.notEqual(req.mac,signedRequest(a.secret,req.issued_at,req.id).mac);
    assert.equal(a.context.answeringPending.id,req.id);
    await a.handle({event:'state',part:'answering/result',value:{id:req.id,status:'accepted_unconfirmed'}});
    assert.equal(a.context.answeringPending,null);
    assert.ok(a.writes.some(x=>x.id==='settings.answeringMachineResult' && x.val==='accepted_unconfirmed'));
    assert.equal(a.writes.some(x=>x.id==='settings.answeringMachine' && x.val==='off'),false);
    await a.handle({event:'state',part:'settings/answering_machine',value:'off'});
    assert.ok(a.writes.some(x=>x.id==='settings.answeringMachine' && x.val==='off'));
    await a.handle({event:'state',part:'status/local_online',value:false});
    assert.ok(a.writes.some(x=>x.id==='settings.answeringMachine' && x.val==='unknown'));
});

test('answering controls cannot run offline, disabled, in learning mode, legacy hybrid or during a door transaction',async()=>{
    for (const flags of [
        {answeringEnabled:false},{cloudOnline:false},{learning:true,learnEnabled:true},
        {mode:'hybrid'},{mode:'local'},{pending:{id:'door'}}]){
        const a=create(); a.context={...a.context,mode:'hybridCloud',answeringEnabled:true,ready:true,online:true,cloudOnline:true,acceptAfter:Date.now()-1,...flags};
        const sent=[]; a.child={stdin:{write:v=>sent.push(v)}}; a.secret='ab'.repeat(32);
        await a.command(a.namespace+'.settings.answeringMachineOn',{val:true,ack:false,ts:Date.now()});
        assert.equal(sent.length,0);
    }
});
test('answering command serializes door transaction and disconnect clears pending',async()=>{
    const a=create(); a.context={...a.context,mode:'hybridCloud',enabled:true,doorAllowed:true,answeringEnabled:true,ready:true,online:true,cloudOnline:true,acceptAfter:Date.now()-1};
    const sent=[]; a.child={stdin:{write:v=>sent.push(JSON.parse(v))}}; a.secret='ab'.repeat(32);
    const state={val:true,ack:false,ts:Date.now()};
    await a.command(a.namespace+'.settings.answeringMachineOn',state);
    await a.command(a.namespace+'.door.open',state);
    assert.equal(sent.length,1);
    assert.equal(sent[0].request.lock,'on');
    await a.handle({event:'state',part:'status/cloud_online',value:false});
    assert.equal(a.context.answeringPending,null);
    assert.ok(a.writes.some(x=>x.id==='settings.answeringMachineResult'&&x.val==='uncertain'));
});
