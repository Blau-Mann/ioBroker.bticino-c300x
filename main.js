'use strict';
const utils = require('@iobroker/adapter-core');
const { spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { mkdir, chmod } = require('node:fs/promises');
const path = require('node:path');
const readline = require('node:readline');
const LOCAL_BUTTONS = { learnDoor: 'door', learnFront: 'front', learnApartment: 'apartment', addFrontVariant: 'front_variant', addApartmentVariant: 'apartment_variant', capture: 'capture', confirm: 'confirm', cancel: 'cancel' };
const { signedRequest, canOpen, signedAnsweringRequest, canAnswer } = require('./lib/safety');
const MODE_STATES = {
    'settings/studio_mode': 'settings.studioMode',
    'settings/silent_mode': 'settings.silentMode',
    'settings/answering_machine': 'settings.answeringMachine'
};

class BticinoC300x extends utils.Adapter {
    constructor(options = {}) {
        super({ ...options, name: 'bticino-c300x' });
        this.child = null;
        this.failureCode = null;
        this.secret = null;
        this.context = { enabled: false, online: false, ready: false, stopping: false, pending: null,
            acceptAfter: Date.now(), lastStateTs: 0, lastCommandAt: 0, learnEnabled: false, lastLearnTs: 0, mode: 'cloud', localOnline: false, cloudOnline: false, doorAllowed: false,
            answeringEnabled: false, answeringPending: null, lastAnsweringTs: 0, lastAnsweringAt: 0 };
        this.on('ready', () => this.start().catch(() => this.fail('initialization_failed')));
        this.on('stateChange', (id, state) => this.command(id, state).catch(() => this.fail('command_handler_failed')));
        this.on('unload', callback => this.stop(callback));
    }

    async resetModeStates() {
        await Promise.all(Object.values(MODE_STATES).map(id => this.setStateAsync(id, 'unknown', true)));
    }

    async start() {
        await this.resetModeStates();
        await Promise.all(['settings.answeringMachineOn','settings.answeringMachineOff','settings.answeringMachineEnabled'].map(id=>this.setStateAsync(id,false,true)));
        await this.setStateAsync('settings.answeringMachineResult', 'idle', true);
        await this.setStateAsync('info.connection', false, true);
        await this.setStateAsync('ring.active', false, true);
        await this.setStateAsync('door.open', false, true);
        await this.setStateAsync('door.result', 'idle', true);
        await this.setStateAsync('info.status', 'initializing', true);
        await this.setStateAsync('info.diagnostic', '', true);
        await this.setStateAsync('door.enabled', false, true);
        const cfg = this.config;
        this.context.learnEnabled = cfg.learnEnabled === true;
        this.context.mode = cfg.mode || 'cloud';
        if (!['cloud', 'hybrid', 'hybridCloud', 'local'].includes(this.context.mode)) return this.fail('invalid_mode');
        const local = this.context.mode !== 'cloud';
        const cloudUnlock = ['cloud', 'hybridCloud'].includes(this.context.mode);
        await Promise.all([
            ...['info.localConnection','info.cloudConnection','ring.frontDoor','ring.apartmentDoor','local.frontLearned','local.apartmentLearned'].map(id=>this.setStateAsync(id,false,true)),
            ...Object.keys(LOCAL_BUTTONS).map(id=>this.setStateAsync('local.'+id,false,true)),
            ...['local.learnKind','local.candidateAddress','local.candidateType','local.learnedAddress','local.learnedType','local.sampleDiagnostic'].map(id=>this.setStateAsync(id,'',true)),
            this.setStateAsync('local.candidateCount',0,true),
            this.setStateAsync('local.sampleFrames',0,true),
            this.setStateAsync('local.sampleIgnored',0,true),
            this.setStateAsync('local.sampleMatches',0,true),
            this.setStateAsync('local.frontSignatureCount',0,true),
            this.setStateAsync('local.apartmentSignatureCount',0,true),
            this.setStateAsync('local.learnStatus',local && this.context.learnEnabled ? 'waiting_connection' : 'disabled',true)
        ]);
        await Promise.all([
            this.setStateAsync('learn.start', false, true),
            this.setStateAsync('learn.stop', false, true),
            this.setStateAsync('learn.active', false, true),
            this.setStateAsync('learn.status', this.context.learnEnabled ? 'waiting_connection' : 'disabled', true),
            this.setStateAsync('learn.address', '', true),
            this.setStateAsync('learn.type', '', true),
            this.setStateAsync('learn.last', 0, true),
            this.setStateAsync('learn.received', 0, true),
            this.setStateAsync('learn.candidates', '[]', true)
        ]);
        if (!cfg.email && (this.context.mode !== 'local' || !cfg.localPassword)) return this.fail('email_required');
        if (this.context.mode === 'local' && !cfg.localHost) return this.fail('local_host_required');
        if (typeof cfg.pythonPath !== 'string' || !path.isAbsolute(cfg.pythonPath)) return this.fail('absolute_python_path_required');
        if (cloudUnlock && cfg.unlockEnabled && !this.context.learnEnabled && (!/^(?:0|[1-9][0-9]{0,5})$/.test(String(cfg.lockAddress)) || !['A', 'B'].includes(cfg.lockType))) {
            return this.fail('confirmed_lock_address_and_type_required');
        }
        this.context.enabled = cloudUnlock && cfg.unlockEnabled === true && !this.context.learnEnabled;
        this.context.answeringEnabled = cloudUnlock && cfg.answeringMachineEnabled === true && !this.context.learnEnabled;
        this.secret = randomBytes(32).toString('hex');
        const data = path.join(utils.getAbsoluteInstanceDataDir(this), 'private');
        await mkdir(data, { recursive: true, mode: 0o700 });
        await chmod(data, 0o700);
        const pythonRoot = path.join(__dirname, 'python');
        // No shell and no credentials in process arguments or environment.
        if (this.context.stopping) return;
        const child = spawn(cfg.pythonPath, ['-u', '-m', 'bridge'], { cwd: pythonRoot, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
        this.child = child;
        const lines = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
        lines.on('line', line => {
            if (line.length > 65536) return this.fail('invalid_worker_message');
            try {
                const msg = JSON.parse(line);
                this.handle(msg).catch(() => this.fail('state_update_failed'));
            } catch (_) { this.fail('invalid_worker_message'); }
        });
        // Raw upstream logs can contain SIP/account identifiers. They are never forwarded.
        child.stderr.on('data', () => {});
        child.stdin.on('error', () => this.fail('worker_pipe_failed'));
        child.on('error', () => this.fail('python_start_failed'));
        // 'close' runs after stdout is drained, so the final structured error is not lost.
        child.on('close', (code, signal) => {
            this.child = null;
            this.context.ready = false;
            this.context.online = false;
            if (!this.context.stopping && !this.failureCode) {
                const suffix = Number.isInteger(code) ? String(code) : (signal || 'unknown');
                this.fail('worker_stopped:' + suffix).catch(() => {});
            }
        });
        this.subscribeStates('door.open');
        this.subscribeStates('settings.answeringMachineOn');
        this.subscribeStates('settings.answeringMachineOff');
        this.subscribeStates('learn.start');
        this.subscribeStates('learn.stop');
        if (local) for (const id of Object.keys(LOCAL_BUTTONS)) this.subscribeStates('local.' + id);
        this.context.acceptAfter = Date.now();
        child.stdin.write(JSON.stringify({ action: 'init', config: {
            state_dir: data, device_name: `ioBroker-C300X-${this.instance}`,
            mode: this.context.mode, local_host: cfg.localHost || '', local_password: cfg.localPassword || '',
            email: cfg.email || '', password: cfg.password || '', provision: cfg.provisionDevice === true,
            auto_renew: cfg.autoRenew === true, plant_id: String(cfg.plantId || ''), gateway_id: String(cfg.gatewayId || ''),
            learn_enabled: this.context.learnEnabled, answering_enabled: this.context.answeringEnabled, unlock_enabled: this.context.enabled, lock_address: String(cfg.lockAddress || ''), lock_type: cfg.lockType || '', secret: this.secret
        } }) + '\n');
    }

    async clearAnswering(result = 'uncertain') {
        const pending = this.context.answeringPending;
        if (!pending) return;
        clearTimeout(pending.timer);
        this.context.answeringPending = null;
        await this.setStateAsync('settings.answeringMachineResult', result, true);
    }

    async updateAnsweringAvailability() {
        const c = this.context;
        const available = c.answeringEnabled && !c.learnEnabled && c.ready && c.online && !c.stopping &&
            (c.mode === 'cloud' || (c.mode === 'hybridCloud' && c.cloudOnline));
        if (!available) await this.clearAnswering();
        await this.setStateAsync('settings.answeringMachineEnabled', available, true);
    }

    async fail(code) {
        this.failureCode = code;
        this.context.online = false;
        this.context.ready = false;
        this.context.localOnline = false;
        this.context.cloudOnline = false;
        this.context.doorAllowed = false;
        if (this.context.pending) {
            clearTimeout(this.context.pending.timer);
            this.context.pending = null;
            await this.setStateAsync('door.result', 'uncertain', true);
        }
        if (!this.context.stopping) {
            await this.updateAnsweringAvailability();
            await this.resetModeStates();
            this.log.warn(`BTicino: ${String(code).slice(0, 160)}`);
            await this.setStateAsync('info.status', String(code).slice(0, 160), true);
            await this.setStateAsync('info.connection', false, true);
            await this.setStateAsync('ring.active', false, true);
            await this.setStateAsync('learn.active', false, true);
            for (const id of ['info.localConnection','info.cloudConnection','door.enabled','ring.frontDoor','ring.apartmentDoor']) await this.setStateAsync(id,false,true);
            if (this.context.learnEnabled) await this.setStateAsync('learn.status', 'worker_error', true);
        }
    }

    async handle(msg) {
        if (this.context.stopping || !msg || typeof msg !== 'object') return;
        if (msg.event === 'fatal') return this.fail(msg.code || 'worker_error');
        if (msg.event === 'message') return this.setStateAsync('info.status', String(msg.code).slice(0, 160), true);
        if (msg.event === 'ready') {
            this.context.ready = true;
            return this.setStateAsync('info.status', 'connecting', true);
        }
        if (msg.event !== 'state') return;
        switch (msg.part) {
            case 'status/online': {
                const online = msg.value === true;
                if (online && !this.context.online) this.context.acceptAfter = Date.now();
                this.context.online = online;
                await this.setStateAsync('info.connection', online, true);
                await this.setStateAsync('info.status', online ? 'connected' : 'offline', true);
                if (this.context.mode === 'cloud') {
                    await this.setStateAsync('info.cloudConnection', online, true);
                    await this.updateAnsweringAvailability();
                } else await this.updateAnsweringAvailability();
                if (!online) { await this.setStateAsync('ring.active', false, true); await this.setStateAsync('ring.frontDoor', false, true); await this.setStateAsync('ring.apartmentDoor', false, true); }
                else await this.setStateAsync('info.diagnostic', '', true);
                break;
            }
            case 'status/diagnostic': await this.setStateAsync('info.diagnostic', String(msg.value), true); break;
            case 'status/local_online':
                this.context.localOnline = msg.value === true;
                if (!this.context.localOnline) {
                    await this.resetModeStates();
                    await this.setStateAsync('ring.apartmentDoor', false, true);
                }
                await this.setStateAsync('info.localConnection', this.context.localOnline, true);
                break;
            case 'settings/studio_mode': case 'settings/silent_mode': case 'settings/answering_machine':
                if (this.context.localOnline && ['on','off'].includes(msg.value))
                    await this.setStateAsync(MODE_STATES[msg.part], msg.value, true);
                break;
            case 'status/cloud_online': {
                const wasCloudOnline = this.context.cloudOnline;
                this.context.cloudOnline = msg.value === true;
                if (!this.context.cloudOnline && this.context.mode === 'hybridCloud') {
                    this.context.doorAllowed = false;
                    await this.setStateAsync('door.enabled', false, true);
                } else if (!wasCloudOnline && this.context.cloudOnline && this.context.mode === 'hybridCloud') {
                    this.context.acceptAfter = Date.now();
                }
                await this.setStateAsync('info.cloudConnection', this.context.cloudOnline, true);
                await this.updateAnsweringAvailability();
                break;
            }
            case 'status/unlock_enabled':
                this.context.doorAllowed = this.context.enabled && !this.context.learnEnabled && msg.value === true;
                await this.setStateAsync('door.enabled', this.context.doorAllowed, true); break;
            case 'local/learn_status':
                if (['ready','disabled','baseline','ready_sample1','sample1','ready_sample2','sample2','confirm_candidate','saved','cancelled','timeout','no_unique_match','samples_differ','limit_reached','offline','save_failed'].includes(msg.value))
                    await this.setStateAsync('local.learnStatus', msg.value, true);
                break;
            case 'local/learn_kind':
                if (['','door','front','apartment','front_variant','apartment_variant'].includes(msg.value)) await this.setStateAsync('local.learnKind', msg.value, true);
                break;
            case 'local/candidate_address': case 'local/learned_address':
                if (typeof msg.value === 'string' && /^(?:|0|[1-9][0-9]{0,5})$/.test(msg.value))
                    await this.setStateAsync(msg.part.endsWith('candidate_address') ? 'local.candidateAddress' : 'local.learnedAddress', msg.value, true);
                break;
            case 'local/candidate_type': case 'local/learned_type':
                if (['','A','B'].includes(msg.value)) await this.setStateAsync(msg.part.endsWith('candidate_type') ? 'local.candidateType' : 'local.learnedType', msg.value, true);
                break;
            case 'local/sample_diagnostic':
                if (['','capturing','matched','no_door_frames','missing_activation','missing_release','pair_timing','baseline_door_activity','conflicting_addresses','repeated_or_ambiguous_frames','inconsistent_pair','door_activity_during_ring','no_ring_frames','ambiguous_ring_signature','conflicting_ring_signature','samples_differ','limit_reached','variant_limit_reached'].includes(msg.value))
                    await this.setStateAsync('local.sampleDiagnostic',msg.value,true);
                break;
            case 'local/sample_frames':
                if (Number.isInteger(msg.value) && msg.value >= 0 && msg.value <= 100) await this.setStateAsync('local.sampleFrames',msg.value,true);
                break;
            case 'local/sample_ignored':
                if (Number.isInteger(msg.value) && msg.value >= 0 && msg.value <= 100) await this.setStateAsync('local.sampleIgnored',msg.value,true);
                break;
            case 'local/front_signature_count': case 'local/apartment_signature_count':
                if (Number.isInteger(msg.value) && msg.value >= 0 && msg.value <= 4)
                    await this.setStateAsync(msg.part === 'local/front_signature_count' ? 'local.frontSignatureCount' : 'local.apartmentSignatureCount',msg.value,true);
                break;
            case 'local/sample_matches':
                if (Number.isInteger(msg.value) && msg.value >= 0 && msg.value <= 2) await this.setStateAsync('local.sampleMatches',msg.value,true);
                break;
            case 'local/candidate_count':
                if (Number.isInteger(msg.value) && msg.value >= 0 && msg.value <= 8) await this.setStateAsync('local.candidateCount', msg.value, true);
                break;
            case 'local/front_learned': case 'local/apartment_learned':
                await this.setStateAsync(msg.part === 'local/front_learned' ? 'local.frontLearned' : 'local.apartmentLearned', msg.value === true, true);
                break;
            case 'ring/front_active': case 'ring/apartment_active':
                await this.setStateAsync(msg.part === 'ring/front_active' ? 'ring.frontDoor' : 'ring.apartmentDoor', msg.value === true, true);
                break;
            case 'ring/front_last': case 'ring/apartment_last':
                if (Number.isSafeInteger(msg.value)) await this.setStateAsync(msg.part === 'ring/front_last' ? 'ring.lastFrontDoor' : 'ring.lastApartmentDoor', msg.value, true);
                break;
            case 'learn/active':
                await this.setStateAsync('learn.active', this.context.learnEnabled && this.context.online && msg.value === true, true); break;
            case 'learn/status':
                if (['disabled','ready','listening','candidate_received','conflicting_candidates','timeout_no_match','offline','stopped','limit_reached'].includes(msg.value))
                    await this.setStateAsync('learn.status', this.context.learnEnabled ? msg.value : 'disabled', true);
                break;
            case 'learn/received':
                if (this.context.learnEnabled && Number.isSafeInteger(msg.value) && msg.value >= 0 && msg.value <= 100)
                    await this.setStateAsync('learn.received', msg.value, true);
                break;
            case 'learn/last':
                if (this.context.learnEnabled && Number.isSafeInteger(msg.value) && msg.value >= 0)
                    await this.setStateAsync('learn.last', msg.value, true);
                break;
            case 'learn/address':
                if (this.context.learnEnabled && typeof msg.value === 'string' && /^(?:|0|[1-9][0-9]{0,5})$/.test(msg.value))
                    await this.setStateAsync('learn.address', msg.value, true);
                break;
            case 'learn/type':
                if (this.context.learnEnabled && ['', 'A', 'B'].includes(msg.value))
                    await this.setStateAsync('learn.type', msg.value, true);
                break;
            case 'learn/candidates':
                if (this.context.learnEnabled && Array.isArray(msg.value) && msg.value.length <= 8 && msg.value.every(x => x && typeof x.address === 'string' && /^(?:0|[1-9][0-9]{0,5})$/.test(x.address) && ['A','B'].includes(x.type))) {
                    // Reconstruct an allowlisted object; never forward raw worker fields.
                    const safe = msg.value.map(x=>({ address:x.address, type:x.type, seen_open:x.seen_open === true, seen_release:x.seen_release === true }));
                    await this.setStateAsync('learn.candidates', JSON.stringify(safe), true);
                }
                break;
            case 'status/cert_expires': await this.setStateAsync('info.certificateExpires', String(msg.value), true); break;
            case 'ring/active': await this.setStateAsync('ring.active', this.context.online && msg.value === true, true); if (this.context.mode === 'cloud') await this.setStateAsync('ring.frontDoor', this.context.online && msg.value === true, true); break;
            case 'ring/last_ms': if (Number.isSafeInteger(msg.value)) { await this.setStateAsync('ring.last', msg.value, true); if (this.context.mode === 'cloud') await this.setStateAsync('ring.lastFrontDoor', msg.value, true); } break;
            case 'ring/event': if (this.context.online && msg.value && typeof msg.value.id === 'string') {
                await this.setStateAsync('ring.event', JSON.stringify(msg.value), true);
                break;
            } break;
            case 'answering/result': {
                const p = this.context.answeringPending;
                if (p && msg.value && (msg.value.id === p.id || msg.value.id === null)) {
                    const status = msg.value.status;
                    const allowed = ['accepted_unconfirmed','uncertain','offline','busy','disabled','cooldown',
                        'invalid_fields','invalid_json','invalid_id','invalid_signature','stale_or_future_request',
                        'duplicate_request','unknown_lock','unlock_disabled','retained_request','payload_too_large',
                        'not_connected','auth_failed'].includes(status) || (typeof status === 'string' && /^rejected_[0-9]{3}$/.test(status));
                    await this.clearAnswering(allowed ? status : 'uncertain');
                }
                break;
            }
            case 'unlock/result': {
                const p = this.context.pending;
                if (p && msg.value && msg.value.id === p.id) {
                    clearTimeout(p.timer);
                    this.context.pending = null;
                    await this.setStateAsync('door.result', String(msg.value.status), true);
                } else if (p && msg.value && msg.value.id === null) {
                    clearTimeout(p.timer);
                    this.context.pending = null;
                    await this.setStateAsync('door.result', `rejected:${String(msg.value.status)}`, true);
                }
                break;
            }
        }
    }

    async learnCommand(id, state) {
        const part = id === `${this.namespace}.learn.start` ? 'learn.start' : 'learn.stop';
        if (!state || state.val !== true || state.ack !== false) return;
        const now = Date.now();
        const valid = Number.isSafeInteger(state.ts) && state.ts >= this.context.acceptAfter &&
            state.ts > this.context.lastLearnTs && state.ts <= now && now - state.ts <= 10000;
        if (valid) this.context.lastLearnTs = state.ts;
        await this.setStateAsync(part, false, true);
        if (!valid || !this.context.learnEnabled || this.context.enabled || this.context.stopping) return;
        if (!this.child || !this.context.online || !this.context.ready) {
            await this.setStateAsync('learn.active', false, true);
            await this.setStateAsync('learn.status', 'offline', true);
            return;
        }
        // The worker accepts only passive learning actions on this private pipe.
        this.child.stdin.write(JSON.stringify({ action: part === 'learn.start' ? 'learn_start' : 'learn_stop' }) + '\n');
    }

    async answeringCommand(id, state) {
        if (!state || state.val !== true || state.ack !== false) return;
        const part = id === this.namespace + '.settings.answeringMachineOn' ? 'settings.answeringMachineOn' : 'settings.answeringMachineOff';
        const enabled = part.endsWith('On');
        const reason = canAnswer(state, this.context);
        if (reason !== 'ok') {
            await this.setStateAsync(part,false,true);
            if (!this.context.answeringPending) await this.setStateAsync('settings.answeringMachineResult', `rejected:${reason}`,true);
            return;
        }
        // Reserve before first await; never overlap SIP MESSAGE transactions.
        this.context.lastAnsweringTs = state.ts;
        this.context.lastAnsweringAt = Date.now();
        const req = signedAnsweringRequest(this.secret, enabled);
        this.context.answeringPending = {id:req.id, timer:setTimeout(()=>this.clearAnswering().catch(()=>{}),30000)};
        await this.setStateAsync(part,false,true);
        const c = this.context;
        if (!c.answeringPending || c.answeringPending.id !== req.id) return;
        await this.setStateAsync('settings.answeringMachineResult','pending',true);
        if (!c.answeringPending || c.answeringPending.id !== req.id) return;
        if (!this.child || !c.online || !c.ready || c.stopping || c.learnEnabled || !c.answeringEnabled || (c.mode === 'hybridCloud' && !c.cloudOnline)) {
            await this.clearAnswering('offline');
            return;
        }
        this.child.stdin.write(JSON.stringify({action:'answering_machine',request:req})+'\n');
    }

    async command(id, state) {
        if ([this.namespace+'.settings.answeringMachineOn',this.namespace+'.settings.answeringMachineOff'].includes(id)) return this.answeringCommand(id,state);
        if (id === `${this.namespace}.learn.start` || id === `${this.namespace}.learn.stop`) return this.learnCommand(id, state);
        const localPart = id.startsWith(this.namespace + '.local.') ? id.slice(this.namespace.length + 7) : '';
        if (Object.hasOwn(LOCAL_BUTTONS, localPart)) {
            if (!state || state.val !== true || state.ack !== false) return;
            const now = Date.now();
            const valid = Number.isSafeInteger(state.ts) && state.ts >= this.context.acceptAfter &&
                state.ts > this.context.lastLearnTs && state.ts <= now && now - state.ts <= 10000;
            if (valid) this.context.lastLearnTs = state.ts;
            await this.setStateAsync('local.'+localPart, false, true);
            if (valid && this.context.mode !== 'cloud' && this.context.learnEnabled && !this.context.enabled &&
                this.context.localOnline && this.context.ready && !this.context.stopping && this.child)
                this.child.stdin.write(JSON.stringify({action:'local_learn',kind:LOCAL_BUTTONS[localPart]}) + '\n');
            return;
        }
        if (id !== `${this.namespace}.door.open` || !state || state.ack !== false || state.val !== true) return;
        const reason = this.context.learnEnabled ? 'learning_mode' : this.context.answeringPending ? 'busy' : canOpen(state, this.context);
        // Reserve before first await to avoid races from double clicks or a state replay.
        if (reason !== 'ok') {
            await this.setStateAsync('door.open', false, true);
            if (!this.context.pending) await this.setStateAsync('door.result', `rejected:${reason}`, true);
            return;
        }
        this.context.lastStateTs = state.ts;
        this.context.lastCommandAt = Date.now();
        const req = signedRequest(this.secret);
        this.context.pending = { id: req.id, timer: setTimeout(() => {
            this.context.pending = null;
            this.setStateAsync('door.result', 'uncertain', true).catch(() => {});
        }, 50000) };
        await this.setStateAsync('door.open', false, true);
        await this.setStateAsync('door.result', 'pending', true);
        // Recheck the live worker; no command is queued for reconnect.
        if (!this.child || !this.context.online || this.context.stopping || (this.context.mode === 'hybridCloud' && (!this.context.cloudOnline || !this.context.doorAllowed))) {
            clearTimeout(this.context.pending?.timer);
            this.context.pending = null;
            await this.setStateAsync('door.result', 'offline', true);
            return;
        }
        this.child.stdin.write(JSON.stringify({ action: 'unlock', request: req }) + '\n');
    }

    stop(callback) {
        this.context.stopping = true;
        this.context.online = false;
        this.context.ready = false;
        const wasUnlockPending = !!this.context.pending;
        const wasAnsweringPending = !!this.context.answeringPending;
        if (wasAnsweringPending) {
            clearTimeout(this.context.answeringPending.timer);
            this.context.answeringPending = null;
        }
        if (this.context.pending) {
            clearTimeout(this.context.pending.timer);
            this.context.pending = null;
        }
        // Never block controller termination on a closing states DB or an unresponsive worker.
        let finished = false;
        let hardTimer;
        let termTimer;
        let stateTimer;
        const finish = () => {
            if (finished) return;
            finished = true;
            clearTimeout(hardTimer);
            clearTimeout(termTimer);
            clearTimeout(stateTimer);
            callback();
        };
        const child = this.child;
        const settleStates = () => {
            stateTimer = setTimeout(finish, 1000);
            Promise.allSettled([
                Promise.resolve().then(() => this.resetModeStates()),
                ...(wasAnsweringPending ? [Promise.resolve().then(()=>this.setStateAsync('settings.answeringMachineResult','uncertain',true))] : []),
                ...['info.connection', 'ring.active', 'door.open', 'door.enabled', 'learn.active', 'learn.start', 'learn.stop', 'info.localConnection', 'info.cloudConnection', 'ring.frontDoor', 'ring.apartmentDoor', 'settings.answeringMachineOn', 'settings.answeringMachineOff', 'settings.answeringMachineEnabled'].map(id =>
                    Promise.resolve().then(() => this.setStateAsync(id, false, true)))
            ]).then(finish);
        };
        if (!child || child.exitCode !== null || child.signalCode !== null) {
            settleStates();
            return;
        }
        child.once('close', settleStates);
        termTimer = setTimeout(() => {
            if (child.exitCode === null && child.signalCode === null) {
                try { child.kill('SIGTERM'); } catch (_) {}
            }
        }, wasUnlockPending ? 50000 : 6000);
        hardTimer = setTimeout(() => {
            if (child.exitCode === null && child.signalCode === null) {
                try { child.kill('SIGKILL'); } catch (_) {}
            }
            finish();
        }, wasUnlockPending ? 55000 : 9000);
        try { child.stdin.end(JSON.stringify({ action: 'stop' }) + '\n'); }
        catch (_) { try { child.kill('SIGTERM'); } catch (_) {} }
    }
}

if (require.main !== module) module.exports = options => new BticinoC300x(options);
else new BticinoC300x();
