"""Validate signed, recent, one-shot requests before accessing a physical lock."""
import hashlib
import hmac
import json
import re
import time


class CommandError(ValueError):
    pass


def command_signature(secret: bytes, topic: str, request_id: str, issued_at: int, lock: str) -> str:
    canonical = f"{topic}\n{request_id}\n{issued_at}\n{lock}".encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


class CommandGuard:
    def __init__(self, secret: bytes, topic: str, locks: dict, enabled: bool):
        self.secret = secret
        self.topic = topic
        self.locks = locks
        self.enabled = enabled
        self.accept_after = int(time.time() * 1000)
        self.seen: dict[str, int] = {}
        self.last_attempt = 0

    def new_session(self):
        self.accept_after = int(time.time() * 1000)

    def validate(self, payload: bytes, retained: bool, now: int | None = None):
        now = int(time.time() * 1000) if now is None else now
        if retained:
            raise CommandError("retained_request")
        if not self.enabled:
            raise CommandError("unlock_disabled")
        if len(payload) > 1024:
            raise CommandError("payload_too_large")
        try:
            req = json.loads(payload)
        except (ValueError, UnicodeError) as err:
            raise CommandError("invalid_json") from err
        if not isinstance(req, dict) or set(req) != {"id", "issued_at", "lock", "mac"}:
            raise CommandError("invalid_fields")
        rid, stamp, lock, mac = (req[k] for k in ("id", "issued_at", "lock", "mac"))
        if not isinstance(rid, str) or not re.fullmatch(r"[a-f0-9]{32}", rid):
            raise CommandError("invalid_id")
        if type(stamp) is not int or stamp < self.accept_after or not 0 <= now - stamp <= 10000:
            raise CommandError("stale_or_future_request")
        if not isinstance(lock, str) or lock not in self.locks:
            raise CommandError("unknown_lock")
        if not isinstance(mac, str) or not re.fullmatch(r"[a-f0-9]{64}", mac):
            raise CommandError("invalid_signature")
        if not hmac.compare_digest(mac, command_signature(self.secret, self.topic, rid, stamp, lock)):
            raise CommandError("invalid_signature")
        self.seen = {k: v for k, v in self.seen.items() if now - v < 60000}
        if rid in self.seen:
            raise CommandError("duplicate_request")
        self.seen[rid] = now
        if now - self.last_attempt < 5000:
            raise CommandError("cooldown")
        self.last_attempt = now
        return req
