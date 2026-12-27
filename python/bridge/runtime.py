"""Standalone SIP worker for an ioBroker adapter; no MQTT or Home Assistant dependencies."""
import asyncio
import datetime as dt
import json
import logging
import time
import uuid
from .guard import CommandGuard, CommandError
from .sip import SafeSIP
from .learn import LearnObserver
from .vendor.sip_client import CallState

LOG = logging.getLogger("bridge")


def now_ms():
    return int(time.time() * 1000)


class ManagedSIP(SafeSIP):
    # The supervisor below owns reconnects; no second concurrent reconnect loop.
    def _schedule_reconnect(self):
        pass


class PipeTransport:
    def __init__(self, config, loop, on_connect, on_disconnect, on_command):
        self.on_connect = on_connect
    def start(self):
        self.on_connect()
    def publish(self, part, value, retain=True):
        print(json.dumps({"event": "state", "part": part, "value": value}, separators=(",", ":")), flush=True)
    def close(self):
        pass


class Bridge:
    def __init__(self, cfg, sip_config, expiry, *, transport_factory=PipeTransport, sip_factory=ManagedSIP):
        self.cfg = dict(cfg)
        # Defense in depth: a learning-permitted instance never controls a lock.
        if self.cfg.get("learn_enabled") is True:
            self.cfg["unlock_enabled"] = False
            self.cfg["answering_enabled"] = False
            self.cfg["locks"] = {}
        cfg = self.cfg
        self.expiry = expiry
        self.loop = asyncio.get_running_loop()
        self.guard = CommandGuard(bytes.fromhex(cfg["command_secret"]) if cfg["unlock_enabled"] else b"",
            cfg["topic_prefix"] + "/unlock/request", cfg["locks"], cfg["unlock_enabled"])
        # Reuse the signed/fresh one-shot validator with a distinct topic and
        # only two fixed actions. These authorizations cannot be used for locks.
        answering_enabled = cfg.get("answering_enabled") is True
        self.answering_guard = CommandGuard(bytes.fromhex(cfg["command_secret"]) if answering_enabled else b"",
            "bticino/300x/answering/request", {"on": {}, "off": {}}, answering_enabled)
        self.answering_task = None
        self.sip = sip_factory(sip_config, on_incoming_call=self.on_ring, on_call_state_changed=self.on_call_state)
        self.pipe = transport_factory(cfg, self.loop, self.on_pipe_connect, self.on_pipe_disconnect, self.on_command)
        self.pipe_connected = False
        self.sip_ready = False
        self.ringing = {}
        self.ring_ids = {}
        self.last_ring = 0
        self.unlock_task = None
        self.ring_tasks = set()
        self.stop_event = asyncio.Event()
        self.learn = LearnObserver(cfg.get("learn_enabled"), self.publish, self.loop)
        self.sip.learn_observer = self.learn.observe if self.learn.enabled else None

    def publish(self, *args, **kwargs):
        self.pipe.publish(*args, **kwargs)

    def status(self):
        self.publish("status/online", bool(self.sip_ready and self.sip.is_healthy))
        self.publish("status/unlock_enabled", self.cfg["unlock_enabled"])
        self.publish("status/cert_expires", self.expiry.isoformat())
        self.publish("ring/active", bool(self.ringing))
        if self.last_ring:
            self.publish("ring/last_ms", self.last_ring)

    def on_pipe_connect(self):
        self.pipe_connected = True
        self.guard.new_session()
        self.answering_guard.new_session()
        LOG.info("Interner Kanal verbunden")
        self.status()
        self.learn.reset()
        self.publish("learn/active", False)
        self.publish("learn/status", "ready" if self.learn.enabled else "disabled")

    def on_pipe_disconnect(self):
        self.pipe_connected = False
        self.learn.finish("offline")
        self.guard.new_session()
        self.answering_guard.new_session()
        LOG.warning("Interner Kanal getrennt")

    def learn_start(self):
        self.learn.start(self.pipe_connected and self.sip_ready and self.sip.is_healthy and not self.stop_event.is_set())

    def learn_stop(self):
        self.learn.finish("stopped")

    def on_ring(self, call):
        if getattr(call, "is_outgoing", False) or not call.call_id:
            return
        stamp = now_ms()
        self.ring_ids = {k: v for k, v in self.ring_ids.items() if stamp - v < 300000}
        if call.call_id in self.ring_ids:
            return
        self.ring_ids[call.call_id] = stamp
        self.ringing[call.call_id] = stamp
        self.last_ring = stamp
        self.publish("ring/active", True)
        self.publish("ring/last_ms", stamp)
        self.publish("ring/event", {"id": uuid.uuid4().hex, "time_ms": stamp}, retain=False)
        LOG.info("Klingelereignis")
        task = self.loop.create_task(self.expire_ring(call.call_id))
        self.ring_tasks.add(task)
        task.add_done_callback(self.ring_tasks.discard)

    def on_call_state(self, call, state):
        if state == CallState.DISCONNECTED:
            self.ringing.pop(call.call_id, None)
            self.publish("ring/active", bool(self.ringing))

    async def expire_ring(self, call_id):
        await asyncio.sleep(60)
        if call_id in self.ringing:
            try:
                await self.sip.reject_incoming_call(call_id, 480, "Temporarily Unavailable")
            except Exception:
                LOG.warning("Klingel-Timeout; lokale Anzeige wird zurückgesetzt")
            finally:
                self.ringing.pop(call_id, None)
                self.publish("ring/active", bool(self.ringing))
        # Preserve the dialog for retransmits for a further 60s before cleanup.
        await asyncio.sleep(60)
        self.sip._calls.pop(call_id, None)

    def result(self, req_id, code):
        self.publish("unlock/result", {"id": req_id, "status": code, "time_ms": now_ms()}, retain=False)

    def on_command(self, payload, retained):
        try:
            req = self.guard.validate(payload, retained)
        except CommandError as exc:
            LOG.warning("Türbefehl abgelehnt: %s", str(exc))
            # Untrusted request IDs are deliberately not echoed.
            self.result(None, str(exc))
            return
        if self.stop_event.is_set() or not self.pipe_connected or not self.sip_ready or not self.sip.is_healthy:
            self.result(req["id"], "offline")
            return
        if (self.unlock_task and not self.unlock_task.done()) or (self.answering_task and not self.answering_task.done()):
            self.result(req["id"], "busy")
            return
        self.unlock_task = self.loop.create_task(self.unlock(req))

    def answering_result(self, req_id, code):
        self.publish("answering/result", {"id": req_id, "status": code}, retain=False)

    def on_answering_command(self, payload, retained):
        try:
            req = self.answering_guard.validate(payload, retained)
        except CommandError as exc:
            self.answering_result(None, str(exc))
            return
        if self.stop_event.is_set() or not self.pipe_connected or not self.sip_ready or not self.sip.is_healthy:
            self.answering_result(req["id"], "offline")
            return
        if (self.unlock_task and not self.unlock_task.done()) or (self.answering_task and not self.answering_task.done()):
            self.answering_result(req["id"], "busy")
            return
        self.answering_task = self.loop.create_task(self.answering(req))

    async def answering(self, req):
        try:
            result = await self.sip.answering_machine_once(req["lock"] == "on")
        except asyncio.CancelledError:
            self.answering_result(req["id"], "uncertain")
            raise
        except Exception:
            result = "uncertain"
        self.answering_result(req["id"], result)
        # No optimistic update of the actual device status, no replay.

    async def unlock(self, req):
        lock = self.cfg["locks"][req["lock"]]
        try:
            result = await self.sip.unlock_once(lock["address"], lock["type"])
        except Exception:
            LOG.error("Unklarer Türöffner-Status; kein automatischer Wiederholversuch")
            result = "uncertain"
        self.result(req["id"], result)
        LOG.info("Türöffner: %s", result)

    async def wait_stop(self, seconds):
        try:
            await asyncio.wait_for(self.stop_event.wait(), seconds)
        except TimeoutError:
            pass

    async def supervise(self):
        backoff = 15
        next_cert_report = 0
        while not self.stop_event.is_set():
            if self.expiry <= dt.datetime.now(dt.timezone.utc):
                LOG.error("SIP-Zertifikat abgelaufen. Bridge beenden und renew ausführen.")
                self.stop_event.set()
                return
            try:
                self.sip._auth_in_progress = False
                self.sip._auth_attempts = 0
                self.sip._proxy_nonce = ""
                connected = await self.sip.connect()
                if not connected:
                    LOG.warning("SIP TLS/Netzwerkverbindung fehlgeschlagen: %s", self.sip.last_error or "unbekannt")
                    self.publish("status/diagnostic", self.sip.last_error or "connection_failed")
                if connected and await self.sip.register():
                    # register() means request sent, not registered until final 200 response.
                    for _ in range(20):
                        if self.sip.is_registered or not self.sip.is_connected or self.stop_event.is_set():
                            break
                        await self.wait_stop(1)
                    self.sip_ready = self.sip.is_healthy
                    if self.sip_ready:
                        self.answering_guard.new_session()
                    self.status()
                    if self.sip_ready:
                        LOG.info("BTicino SIP registriert")
                        backoff = 15
                        while self.sip.is_healthy and not self.stop_event.is_set():
                            if time.monotonic() >= next_cert_report:
                                days = (self.expiry - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
                                if days < 30:
                                    LOG.warning("SIP-Zertifikat läuft in %.1f Tagen ab; renew bei gestoppter Bridge", days)
                                next_cert_report = time.monotonic() + 86400
                            if self.expiry <= dt.datetime.now(dt.timezone.utc):
                                break
                            await self.wait_stop(2)
            except Exception:
                LOG.warning("SIP-Verbindung fehlgeschlagen (keine Zugangsdaten ausgegeben)")
            finally:
                self.sip_ready = False
                self.learn.finish("offline")
                self.ringing.clear()
                self.status()
                # Give an already authorized two-part unlock time to send release.
                if self.unlock_task and not self.unlock_task.done():
                    try:
                        await asyncio.wait_for(asyncio.shield(self.unlock_task), timeout=45)
                    except TimeoutError:
                        self.unlock_task.cancel()
                        await asyncio.gather(self.unlock_task, return_exceptions=True)
                if self.answering_task and not self.answering_task.done():
                    self.answering_task.cancel()
                    await asyncio.gather(self.answering_task, return_exceptions=True)
                await self.sip.disconnect(intentional=True)
                tasks = list(self.ring_tasks)
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                self.ring_tasks.clear()
                self.sip._calls.clear()
            if not self.stop_event.is_set():
                LOG.warning("SIP offline; neuer Verbindungsversuch in %d s", backoff)
                await self.wait_stop(backoff)
                backoff = min(backoff * 2, 300)

    async def run(self):
        self.pipe.start()
        try:
            await self.supervise()
        finally:
            self.sip_ready = False
            self.learn.finish("stopped")
            self.status()
            await asyncio.to_thread(self.pipe.close)
