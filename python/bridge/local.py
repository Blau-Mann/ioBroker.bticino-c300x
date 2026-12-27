"""Authenticated, read-only local OpenWebNet monitor. Door commands use SIP only."""
import asyncio
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import time
import uuid
from pathlib import Path
from .config import ConfigError, SelectAPI, private_json, read_json
from .runtime import PipeTransport, Bridge, now_ms

ACK = "*#*1##"
DOOR = re.compile(r"\*8\*(19|20|21|22)\*(0|[1-9][0-9]{0,5})##")
RING = re.compile(r"\*(?:7|8)\*[0-9]{1,6}(?:\*[0-9#]{1,12}){1,5}##")
# Extended event envelope observed in two independent floor-call measurements
# on Classe 300X 1.7.19. These are candidate patterns, not documented semantics.
# Exact instance-specific frames must still be learned; do not accept arbitrary
# WHO or status/query frames, door activation/release or authentication data.
RING_ENTRY_EXT = re.compile(r"\*8\*(?:1|9)#13#[0-9]{1,6}\*[0-9]{1,6}##")
RING_AV_EXT = re.compile(r"\*7\*(?:58#14(?:#[0-9]{1,6}){3}|59#14(?:#[0-9]{1,6}){2})\*##")
NETWORKS = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def local_host(host):
    try:
        addr = ipaddress.IPv4Address(host)
        if any(addr in net for net in NETWORKS):
            return str(addr)
    except (ValueError, TypeError):
        pass
    raise ConfigError("local_private_ipv4_required")


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def encode(s):
    return "".join(f"{int(c, 16):02d}" for c in s)


def decode(s):
    if not re.fullmatch(r"(?:0[0-9]|1[0-5]){64}", s):
        raise ValueError("invalid_challenge")
    return "".join(format(int(s[i:i+2]), "x") for i in range(0, len(s), 2))


class AuthError(Exception):
    pass


class Session:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def read(self, timeout=5):
        async def frame():
            raw = await self.reader.readuntil(b"##")
            return raw.decode("ascii")
        return await asyncio.wait_for(frame(), timeout)

    async def send(self, frame):
        self.writer.write(frame.encode("ascii"))
        await asyncio.wait_for(self.writer.drain(), 5)

    async def close(self):
        self.writer.close()
        try:
            await asyncio.wait_for(self.writer.wait_closed(), 2)
        except (OSError, TimeoutError):
            pass

    @classmethod
    async def connect(cls, host, key):
        r, w = await asyncio.wait_for(asyncio.open_connection(host, 20000, limit=2048), 5)
        s = cls(r, w)
        try:
            sock = w.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                for option, value in (("TCP_KEEPIDLE", 15), ("TCP_KEEPINTVL", 5), ("TCP_KEEPCNT", 3)):
                    if hasattr(socket, option):
                        sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, option), value)
            if await s.read() != ACK:
                raise AuthError("bad_greeting")
            await s.send("*99*1##")
            if await s.read() != "*98*2##":
                raise AuthError("sha256_required")
            await s.send(ACK)
            challenge = await s.read()
            if not challenge.startswith("*#"):
                raise AuthError("bad_challenge")
            ra = decode(challenge[2:-2])
            rb = secrets.token_hex(32)
            kab = digest(key)
            await s.send("*#" + encode(rb) + "*" + encode(digest(ra + rb + "736F70653E" + "636F70653E" + kab)) + "##")
            expected = "*#" + encode(digest(ra + rb + kab)) + "##"
            if not hmac.compare_digest(await s.read(), expected):
                raise AuthError("mutual_authentication_failed")
            await s.send(ACK)
            return s
        except BaseException:
            await s.close()
            raise


async def credentials(cfg):
    host = local_host(cfg.get("local_host"))
    account = digest(cfg.get("email", "").strip().lower())
    plant, gateway = cfg.get("plant_id", ""), cfg.get("gateway_id", "")
    directory = Path(cfg["state_dir"])
    selection = digest("|".join((host, account, plant, gateway, cfg["device_name"])))
    key = cfg.get("local_password") or ""
    if not key:
        cache = directory / "openwebnet.json"
        if cache.exists():
            data = read_json(cache, private=True)
            if data.get("selection") == selection:
                key = data.get("key", "")
        if not key:
            if not cfg.get("email") or not cfg.get("password"):
                raise ConfigError("local_key_or_cloud_credentials_required")
            # Reuse the previously selected installation if available; never provision here.
            sip_path = directory / "sip.json"
            if sip_path.exists():
                sip = read_json(sip_path, private=True)
                if sip.get("account_hash") == account and sip.get("device_name") == cfg["device_name"]:
                    plant = plant or str(sip["plant_id"])
                    gateway = gateway or str(sip["gateway_id"])
            async with SelectAPI(cfg["email"].strip(), cfg["password"], plant=plant or None, gateway=gateway or None) as api:
                await api.login()
                plants = await api.get_plants()
                gateways = await api.get_gateways(str(plants[0]["PlantId"]))
                key = gateways[0].get("PswOpen")
                if not isinstance(key, str) or not key or len(key) > 1024:
                    raise ConfigError("local_key_unavailable")
            private_json(cache, {"selection": selection, "key": key})
    if not isinstance(key, str) or not key or len(key) > 1024:
        raise ConfigError("invalid_local_key")
    return host, key, digest(selection + "|" + digest(key))


def ring_frame(frame):
    if re.match(r"\*8\*(?:19|20|21|22)(?:\*|#)", frame):
        return False
    return bool(RING.fullmatch(frame) or RING_ENTRY_EXT.fullmatch(frame) or RING_AV_EXT.fullmatch(frame))


def valid_lock(obj):
    return (isinstance(obj, dict) and set(obj) == {"address", "type"}
            and isinstance(obj["address"], str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", obj["address"])
            and obj["type"] in ("A", "B"))


def valid_signature(obj):
    return (isinstance(obj, list) and 1 <= len(obj) <= 8 and
            all(isinstance(f, str) and ring_frame(f) for f in obj) and len(set(obj)) == len(obj))


class Learner:
    """Five-second baseline, two independent 30-second samples, explicit confirmation."""
    SAMPLE_SECONDS = 30
    MAX_SECOND_RETRIES = 3
    def __init__(self, profile, publish, save, loop, enabled, clock=time.monotonic):
        self.profile, self.publish, self.save, self.loop = profile, publish, save, loop
        self.enabled, self.clock = enabled, clock
        self.timer = None
        self.kind = ""
        self.phase = "ready" if enabled else "disabled"
        self.baseline = set()
        self.frames = []
        self.first = self.candidate = None
        self.retries = 0
        self.sample_reason = ""
        self.sample_frames = 0

    def state(self, phase):
        self.phase = phase
        self.publish("local/learn_status", phase)
        self.publish("local/learn_kind", self.kind)
        visible = self.candidate or self.first
        self.publish("local/candidate_address", visible["address"] if self.kind == "door" and visible else "")
        self.publish("local/candidate_type", visible["type"] if self.kind == "door" and visible else "")
        self.publish("local/candidate_count", len(visible) if self.kind != "door" and visible else 0)
        self.publish("local/sample_diagnostic", self.sample_reason)
        self.publish("local/sample_frames", self.sample_frames)
        self.publish("local/sample_matches", 2 if self.candidate else 1 if self.first else 0)

    def cancel(self, phase="cancelled"):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        self.kind = ""
        self.baseline.clear()
        self.frames.clear()
        self.first = self.candidate = None
        self.retries = 0
        self.state(phase)

    def schedule(self, seconds, fn):
        if self.timer:
            self.timer.cancel()
        self.timer = self.loop.call_later(seconds, fn)

    def begin(self, kind):
        if not self.enabled or kind not in ("door", "front", "apartment"):
            return
        self.sample_reason = ""
        self.sample_frames = 0
        self.cancel("ready")
        self.kind = kind
        self.state("baseline")
        self.schedule(5, self.ready_first)

    def ready_first(self):
        self.state("ready_sample1")
        self.schedule(120, lambda: self.cancel("timeout"))

    def capture(self):
        if self.phase not in ("ready_sample1", "ready_sample2"):
            return
        self.frames.clear()
        self.sample_reason = "capturing"
        self.sample_frames = 0
        self.state("sample1" if self.phase == "ready_sample1" else "sample2")
        self.schedule(self.SAMPLE_SECONDS, self.finish)

    def observe(self, frame):
        if not (DOOR.fullmatch(frame) or ring_frame(frame)):
            return
        if self.phase == "baseline":
            self.baseline.add(frame)
            if len(self.baseline) > 100:
                self.cancel("limit_reached")
        elif self.phase in ("sample1", "sample2"):
            self.frames.append((self.clock(), frame))
            if len(self.frames) > 100:
                self.sample_reason = "limit_reached"
                self.sample_frames = min(len(self.frames), 100)
                self.cancel("limit_reached")

    def sample(self):
        door_frames = [(t, DOOR.fullmatch(f)) for t, f in self.frames if DOOR.fullmatch(f)]
        self.sample_frames = len(door_frames) if self.kind == "door" else len(self.frames)
        if self.kind == "door":
            # Ignore contiguous retransmissions of the same phase only. Never accept
            # competing addresses, a new activation after release, or incomplete pairs.
            if any(DOOR.fullmatch(f) for f in self.baseline):
                self.sample_reason = "baseline_door_activity"
                return None
            if not door_frames:
                self.sample_reason = "no_door_frames"
                return None
            sequence = []
            for t, match in door_frames:
                code, address = match.groups()
                token = (code, address)
                if sequence and sequence[-1][1] == token:
                    if t - sequence[-1][0] > 1:
                        self.sample_reason = "repeated_or_ambiguous_frames"
                        return None
                    continue
                sequence.append((t, token))
            addresses = {address for _, (_, address) in sequence}
            if len(addresses) != 1:
                self.sample_reason = "conflicting_addresses"
                return None
            if self.first and addresses != {self.first["address"]}:
                self.sample_reason = "samples_differ"
                return None
            if self.first and any(("A" if code in ("19", "20") else "B") != self.first["type"] for _, (code, _) in sequence):
                self.sample_reason = "samples_differ"
                return None
            if len(sequence) == 1:
                self.sample_reason = "missing_release" if sequence[0][1][0] in ("19", "21") else "missing_activation"
                return None
            if len(sequence) != 2:
                self.sample_reason = "repeated_or_ambiguous_frames"
                return None
            (t1, (code, address)), (t2, (release, _)) = sequence
            if code not in ("19", "21") or release != str(int(code)+1):
                self.sample_reason = "inconsistent_pair"
                return None
            if not 0 <= t2-t1 <= 5:
                self.sample_reason = "pair_timing"
                return None
            self.sample_reason = "matched"
            return {"address": address, "type": "A" if code == "19" else "B"}
        if door_frames:
            self.sample_reason = "door_activity_during_ring"
            return None
        signature = sorted({f for _, f in self.frames if ring_frame(f) and f not in self.baseline})
        other = self.profile.get("apartment" if self.kind == "front" else "front", [])
        if not signature:
            self.sample_reason = "no_ring_frames"
            return None
        if not valid_signature(signature):
            self.sample_reason = "ambiguous_ring_signature"
            return None
        if other and (set(signature) <= set(other) or set(other) <= set(signature)):
            self.sample_reason = "conflicting_ring_signature"
            return None
        self.sample_reason = "matched"
        return signature

    def finish(self):
        if self.phase not in ("sample1", "sample2"):
            return
        second = self.phase == "sample2"
        candidate = self.sample()
        if not candidate:
            # Empty or incomplete second samples may be repeated without discarding
            # the first. Contradictory activity always invalidates the first.
            retryable = {"no_door_frames", "missing_activation", "missing_release",
                         "pair_timing", "no_ring_frames"}
            if second and self.first and self.sample_reason in retryable and self.retries < self.MAX_SECOND_RETRIES:
                self.retries += 1
                self.state("ready_sample2")
                self.schedule(120, lambda: self.cancel("timeout"))
            else:
                self.cancel("samples_differ" if self.sample_reason == "samples_differ" else "no_unique_match")
        elif not second:
            self.first = candidate
            self.state("ready_sample2")
            self.schedule(120, lambda: self.cancel("timeout"))
        elif candidate != self.first:
            self.sample_reason = "samples_differ"
            self.cancel("samples_differ")
        else:
            self.candidate = candidate
            self.state("confirm_candidate")
            self.schedule(120, lambda: self.cancel("timeout"))

    def confirm(self):
        if self.phase != "confirm_candidate" or not self.candidate:
            return
        updated = {**self.profile, self.kind: self.candidate}
        self.save(updated)
        self.profile.update(updated)
        self.cancel("saved")


def load_profile(path, identity):
    if not path.exists():
        return {}
    data = read_json(path, private=True)
    if data.get("identity") != identity:
        return {}
    obj = data.get("profile")
    if not isinstance(obj, dict) or set(obj) - {"door", "front", "apartment"}:
        raise ConfigError("invalid_local_profile")
    if "door" in obj and not valid_lock(obj["door"]):
        raise ConfigError("invalid_local_lock")
    if any(not valid_signature(obj[k]) for k in ("front", "apartment") if k in obj):
        raise ConfigError("invalid_local_ring_profile")
    if "front" in obj and "apartment" in obj:
        a, b = set(obj["front"]), set(obj["apartment"])
        if a <= b or b <= a:
            raise ConfigError("ambiguous_local_ring_profile")
    return obj


class LocalBridge:
    def __init__(self, cfg, host, key, identity, cloud=None, expiry=None):
        self.host, self.key, self.cloud = host, key, None
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        self.pipe = PipeTransport(cfg, self.loop, lambda: None, lambda: None, self.on_command)
        self.online = self.cloud_online = False
        self.learning = cfg.get("learn_enabled") is True
        self.enabled = cfg.get("mode") == "hybridCloud" and cfg.get("unlock_enabled") is True and not self.learning
        self.path = Path(cfg["state_dir"]) / "local-profile.json"
        self.identity = identity
        self.profile = load_profile(self.path, identity) if host else {}
        self.learner = Learner(self.profile, self.publish, self.save, self.loop, self.learning)
        self.ring_timers = {}
        self.last_rings = {}
        self.recent = {}
        if cloud is not None:
            owner = self
            class Relay(PipeTransport):
                def publish(self, part, value, retain=True):
                    if part == "status/online":
                        owner.cloud_online = value is True
                        owner.status()
                    elif part == "ring/event":
                        owner.ring("front")
                    elif part in ("status/cert_expires", "status/diagnostic", "unlock/result"):
                        owner.publish(part, value, retain)
            locks = {}
            if self.enabled:
                address, typ = cfg.get("lock_address"), cfg.get("lock_type")
                if not isinstance(address, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", address) or typ not in ("A", "B"):
                    raise ConfigError("unconfirmed_lock_address_or_type")
                locks["haustuer"] = {"address": int(address), "type": typ}
            self.cloud = Bridge({"topic_prefix": "bticino/300x", "unlock_enabled": self.enabled,
                                 "locks": locks, "command_secret": cfg["secret"], "learn_enabled": False},
                                cloud, expiry, transport_factory=Relay)

    def publish(self, part, value, retain=True):
        self.pipe.publish(part, value, retain)

    def save(self, profile):
        private_json(self.path, {"identity": self.identity, "profile": profile})

    def status(self):
        self.publish("status/local_online", self.online)
        self.publish("status/cloud_online", self.cloud_online)
        self.publish("status/online", self.online or self.cloud_online)
        self.publish("status/unlock_enabled", self.cloud_online and self.enabled and self.cloud is not None and not self.stop_event.is_set())
        lock = self.profile.get("door", {})
        self.publish("local/learned_address", lock.get("address", ""))
        self.publish("local/learned_type", lock.get("type", ""))
        self.publish("local/front_learned", "front" in self.profile)
        self.publish("local/apartment_learned", "apartment" in self.profile)

    def local_action(self, action):
        if not self.online or not self.learning or self.stop_event.is_set():
            return
        if action in ("door", "front", "apartment"):
            self.learner.begin(action)
        elif action == "capture":
            self.learner.capture()
        elif action == "confirm":
            try:
                self.learner.confirm()
            except OSError:
                self.learner.cancel("save_failed")
            self.status()
        elif action == "cancel":
            self.learner.cancel()

    def learn_start(self):
        pass

    def learn_stop(self):
        self.learner.cancel()

    def ring(self, kind):
        now = time.monotonic()
        if self.stop_event.is_set() or now - self.last_rings.get(kind, -100) < 3:
            return
        self.last_rings[kind] = now
        stamp = now_ms()
        self.publish(f"ring/{kind}_active", True)
        self.publish(f"ring/{kind}_last", stamp)
        if kind == "front":
            self.publish("ring/active", True)
            self.publish("ring/last_ms", stamp)
            self.publish("ring/event", {"id": uuid.uuid4().hex, "time_ms": stamp}, False)
        if kind in self.ring_timers:
            self.ring_timers[kind].cancel()
        self.ring_timers[kind] = self.loop.call_later(3, self.clear_ring, kind)

    def clear_ring(self, kind):
        self.publish(f"ring/{kind}_active", False)
        if kind == "front":
            self.publish("ring/active", False)

    def observe(self, frame):
        self.learner.observe(frame)
        if self.learning or not ring_frame(frame):
            return
        now = time.monotonic()
        allowed = set(self.profile.get("front", [])) | set(self.profile.get("apartment", []))
        if frame not in allowed:
            return
        self.recent = {f: t for f, t in self.recent.items() if now - t <= 5}
        self.recent[frame] = now
        matches = [kind for kind in ("front", "apartment")
                   if self.profile.get(kind) and set(self.profile[kind]) <= self.recent.keys()]
        if len(matches) == 1:
            self.ring(matches[0])
            self.recent.clear()
        elif matches:
            self.recent.clear()

    def result(self, ident, status):
        self.publish("unlock/result", {"id": ident, "status": status, "time_ms": now_ms()}, False)

    def on_command(self, payload, retained):
        # There is exactly one active command transport; no automatic fallback.
        # Bridge validates signed command, freshness, cooldown and SIP readiness.
        if not self.enabled or self.stop_event.is_set():
            self.result(None, "unlock_disabled")
        elif not self.cloud or not self.cloud_online:
            self.result(None, "cloud_offline")
        else:
            self.cloud.on_command(payload, retained)

    async def monitor(self):
        delay = 2
        while not self.stop_event.is_set():
            session = None
            try:
                session = await Session.connect(self.host, self.key)
                self.online = True
                self.status()
                self.publish("status/diagnostic", "")
                self.learner.state("ready" if self.learning else "disabled")
                delay = 2
                while not self.stop_event.is_set():
                    # No idle-read cancellation: a partial frame may be in the buffer.
                    self.observe(await session.read(None))
            except asyncio.CancelledError:
                raise
            except AuthError:
                self.publish("status/diagnostic", "local_authentication_failed")
                delay = 300
            except Exception:
                self.publish("status/diagnostic", "local_connection_failed")
            finally:
                self.online = False
                self.recent.clear()
                self.learner.cancel("offline" if self.learning else "disabled")
                self.status()
                if session:
                    await session.close()
            if self.stop_event.is_set():
                return
            await asyncio.sleep(delay)
            delay = min(delay * 2, 60)

    async def run(self):
        self.pipe.start()
        self.status()
        tasks = []
        monitor_task = None
        if self.host:
            monitor_task = asyncio.create_task(self.monitor())
            tasks.append(monitor_task)
        else:
            self.publish("status/diagnostic", "local_setup_failed_cloud_continues")
            self.learner.state("offline" if self.learning else "disabled")
        if self.cloud:
            tasks.append(asyncio.create_task(self.cloud.run()))
        try:
            await self.stop_event.wait()
        finally:
            self.online = False
            if self.cloud:
                self.cloud.stop_event.set()
            if monitor_task:
                monitor_task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.cloud_online = False
            self.status()
            for kind, timer in self.ring_timers.items():
                timer.cancel()
                self.clear_ring(kind)
            self.pipe.close()
