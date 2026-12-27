'use strict';
const { createHmac, randomBytes } = require('node:crypto');

function signedRequest(secret, stamp = Date.now(), id = randomBytes(16).toString('hex')) {
    const lock = 'haustuer';
    const topic = 'bticino/300x/unlock/request'; // Internal protocol identifier, not an MQTT topic.
    const mac = createHmac('sha256', Buffer.from(secret, 'hex')).update(`${topic}\n${id}\n${stamp}\n${lock}`, 'utf8').digest('hex');
    return { id, issued_at: stamp, lock, mac };
}

function canOpen(state, context, now = Date.now()) {
    if (!state || state.val !== true || state.ack !== false) return 'not_command';
    if (!Number.isSafeInteger(state.ts) || state.ts < context.acceptAfter || now - state.ts > 10000 || state.ts > now) return 'stale';
    if (!context.enabled) return 'disabled';
    if (!context.online || !context.ready || context.stopping) return 'offline';
    if (['local', 'hybrid'].includes(context.mode)) return 'disabled';
    if (context.mode === 'hybridCloud' && (!context.cloudOnline || !context.doorAllowed)) return 'cloud_offline';
    if (context.pending) return 'busy';
    if (state.ts <= context.lastStateTs) return 'duplicate';
    if (now - context.lastCommandAt < 5000) return 'cooldown';
    return 'ok';
}

// Separate namespace: a voicemail request can never authorize a door command.
function signedAnsweringRequest(secret, enabled, stamp = Date.now(), id = randomBytes(16).toString('hex')) {
    if (typeof enabled !== 'boolean') throw new TypeError('boolean required');
    const lock = enabled ? 'on' : 'off';
    const topic = 'bticino/300x/answering/request';
    const mac = createHmac('sha256', Buffer.from(secret, 'hex')).update(`${topic}\n${id}\n${stamp}\n${lock}`, 'utf8').digest('hex');
    return { id, issued_at: stamp, lock, mac };
}

function canAnswer(state, context, now = Date.now()) {
    if (!state || state.val !== true || state.ack !== false) return 'not_command';
    if (!Number.isSafeInteger(state.ts) || state.ts < context.acceptAfter || now - state.ts > 10000 || state.ts > now) return 'stale';
    if (!context.answeringEnabled || context.learnEnabled || !['cloud','hybridCloud'].includes(context.mode)) return 'disabled';
    if (!context.ready || context.stopping || !context.online || (context.mode === 'hybridCloud' && !context.cloudOnline)) return 'offline';
    if (context.pending || context.answeringPending) return 'busy';
    if (state.ts <= context.lastAnsweringTs) return 'duplicate';
    if (now - context.lastAnsweringAt < 5000) return 'cooldown';
    return 'ok';
}

module.exports = { signedRequest, canOpen, signedAnsweringRequest, canAnswer };
