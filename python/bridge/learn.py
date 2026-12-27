"""Time-limited, passive OpenWebNet observation. Never sends a control message.

Only recognized complete SIP request bodies are parsed. No SIP headers, caller
identifiers, credentials, or raw packet content are published or retained.
"""
import re
import time

METHODS = {"MESSAGE", "INFO", "NOTIFY"}
TYPES = {"text/plain", "application/x-openwebnet", "application/openwebnet"}
COMMAND = re.compile(r"\*8\*(19|20|21|22)\*(0|[1-9][0-9]{0,5})##")
MAX_MESSAGES = 100
MAX_CANDIDATES = 8
WINDOW_SECONDS = 120


def parse_candidate(message):
    """Recognize only a complete, unambiguous single request; not a response."""
    if not isinstance(message, str) or len(message) > 32768:
        return None
    headers, sep, body = message.partition("\r\n\r\n")
    if not sep or len(body) > 64:
        return None
    lines = headers.split("\r\n")
    first = lines[0].split()
    if len(first) != 3 or first[0] not in METHODS or first[2] != "SIP/2.0":
        return None

    def values(name):
        return [v.strip() for line in lines[1:] if ":" in line
                for k, v in [line.split(":", 1)] if k.strip().lower() == name]

    ctype, length, cseq = values("content-type"), values("content-length"), values("cseq")
    if len(ctype) != 1 or ctype[0].split(";", 1)[0].strip().lower() not in TYPES:
        return None
    if len(length) != 1 or not re.fullmatch(r"[0-9]{1,5}", length[0]) or int(length[0]) != len(body.encode("utf-8")):
        return None
    if len(cseq) != 1 or not re.fullmatch(r"[0-9]{1,10} " + first[0], cseq[0]):
        return None
    match = COMMAND.fullmatch(body.strip())
    if not match:
        return None
    code, address = match.groups()
    return {"address": address, "type": "A" if code in ("19", "20") else "B",
            "phase": "open" if code in ("19", "21") else "release"}


class LearnObserver:
    def __init__(self, enabled, publish, loop, clock=time.monotonic, window=WINDOW_SECONDS):
        self.enabled = enabled is True
        self.publish = publish
        self.loop = loop
        self.clock = clock
        self.window = window
        self.active = False
        self.deadline = 0
        self.timer = None
        self.received = 0
        self.candidates = {}
        self.last = 0

    def reset(self):
        self.received = 0
        self.candidates.clear()
        self.last = 0
        self.publish("learn/received", 0)
        self.publish("learn/candidates", [])
        self.publish("learn/address", "")
        self.publish("learn/type", "")
        self.publish("learn/last", 0)

    def start(self, online):
        if not self.enabled or not online:
            self.publish("learn/status", "disabled" if not self.enabled else "offline")
            return False
        if self.active:
            return False
        self.reset()
        self.active = True
        self.deadline = self.clock() + self.window
        self.timer = self.loop.call_later(self.window, self.expire)
        self.publish("learn/status", "listening")
        self.publish("learn/active", True)
        return True

    def finish(self, status):
        if not self.active:
            return
        self.active = False
        if self.timer:
            self.timer.cancel()
            self.timer = None
        self.publish("learn/active", False)
        self.publish("learn/status", status)

    def expire(self):
        if not self.active:
            return
        count = len(self.candidates)
        self.finish("timeout_no_match" if not count else "candidate_received" if count == 1 else "conflicting_candidates")

    def observe(self, message):
        if not self.active or not isinstance(message, str):
            return
        if self.clock() >= self.deadline:
            self.expire()
            return
        first = message.split(" ", 1)[0]
        if first not in METHODS:
            return
        self.received += 1
        self.publish("learn/received", self.received)
        candidate = parse_candidate(message)
        if candidate:
            key = (candidate["address"], candidate["type"])
            if key not in self.candidates and len(self.candidates) >= MAX_CANDIDATES:
                self.finish("limit_reached")
                return
            record = self.candidates.setdefault(key, {"address": key[0], "type": key[1],
                                                       "seen_open": False, "seen_release": False})
            record["seen_" + candidate["phase"]] = True
            self.last = int(time.time() * 1000)
            self.publish("learn/last", self.last)
            self.publish("learn/candidates", list(self.candidates.values()))
            single = len(self.candidates) == 1
            self.publish("learn/address", key[0] if single else "")
            self.publish("learn/type", key[1] if single else "")
            self.publish("learn/status", "candidate_received" if single else "conflicting_candidates")
        if self.received >= MAX_MESSAGES:
            self.finish("limit_reached")
