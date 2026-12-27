'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHmac } = require('node:crypto');
const { signedRequest, canOpen } = require('../lib/safety');
const NOW = 1700000000000;
const ready = { enabled: true, online: true, ready: true, stopping: false, pending: null, acceptAfter: NOW-1, lastStateTs: 0, lastCommandAt: 0 };
const command = { val: true, ack: false, ts: NOW };
for (const [label,state,ctx,expected] of [
 ['explicit fresh command',command,ready,'ok'],
 ['initial acked state',{...command,ack:true},ready,'not_command'],
 ['false is not a request',{...command,val:false},ready,'not_command'],
 ['old command',{...command,ts:NOW-20000},ready,'stale'],
 ['disabled',command,{...ready,enabled:false},'disabled'],
 ['offline',command,{...ready,online:false},'offline'],
 ['unregistered',command,{...ready,ready:false},'offline'],
 ['stopping',command,{...ready,stopping:true},'offline'],
 ['busy',command,{...ready,pending:{}},'busy'],
 ['duplicate',command,{...ready,lastStateTs:NOW},'duplicate'],
 ['cooldown',command,{...ready,lastCommandAt:NOW-1},'cooldown'],
 ['pre-reconnect',command,{...ready,acceptAfter:NOW+1},'stale'],
]) test(label,()=>assert.equal(canOpen(state,ctx,NOW),expected));
test('signature matches Python canonical message',()=>{
 const key='ab'.repeat(32), id='12'.repeat(16);
 const req=signedRequest(key,NOW,id);
 assert.equal(req.mac,createHmac('sha256',Buffer.from(key,'hex')).update(`bticino/300x/unlock/request\n${id}\n${NOW}\nhaustuer`).digest('hex'));
 assert.equal(req.issued_at,NOW);
});
