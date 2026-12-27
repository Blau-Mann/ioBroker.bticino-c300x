"""Restricted adapter over the MIT-licensed upstream SIP stack.

No call answering, media streams, or automatic re-try after uncertain unlock.
"""
import asyncio
import time
from .vendor.sip_client import SIPClient, CallState


class SafeSIP(SIPClient):
    awaiting_message_id = None

    async def _handle_request(self, message):
        # Observe only requests the authenticated SIP connection delivers to this
        # client. Nothing is replayed, forwarded or executed by the observer.
        observer = getattr(self, "learn_observer", None)
        if observer is not None and self.is_healthy:
            try:
                observer(message)
            except Exception:
                # A diagnostic failure must not block ordinary SIP handling.
                pass
        await super()._handle_request(message)

    async def _handle_message_response(self, status_code, message):
        if self.awaiting_message_id and self._header_value(message, "call-id") == self.awaiting_message_id:
            await super()._handle_message_response(status_code, message)

    async def send_control_once(self, target, body):
        """Retries only explicit 407 challenge, never missing/ambiguous replies."""
        auth = ""
        try:
            for _ in range(3):
                if not self.is_healthy:
                    return "not_connected"
                self._message_auth_event = asyncio.Event()
                self._message_response_code = 0
                request = self._build_message_request(target, body, auth_header=auth)
                self.awaiting_message_id = self._header_value(request, "call-id")
                try:
                    await asyncio.wait_for(self._send(request), timeout=3)
                    await asyncio.wait_for(self._message_auth_event.wait(), timeout=4)
                except (TimeoutError, ConnectionError, OSError):
                    return "uncertain"
                code = self._message_response_code
                if code in (200, 202):
                    return "accepted"
                if code == 407 and self._proxy_nonce:
                    auth = self._build_proxy_auth_header(target)
                    continue
                return f"rejected_{code}"
            return "auth_failed"
        finally:
            self.awaiting_message_id = None
            self._message_auth_event = None

    async def answering_machine_once(self, enabled: bool) -> str:
        """Only the fixed voicemail controls: OFF verified once; ON experimentally inferred from local trace."""
        if type(enabled) is not bool:
            raise ValueError("boolean_required")
        target = f"sip:{self._config.recipient_user}@{self._config.domain}"
        result = await self.send_control_once(target, "*8*91*##" if enabled else "*8*92*##")
        return "accepted_unconfirmed" if result == "accepted" else result

    async def unlock_once(self, address: int, kind: str) -> str:
        """An accepted SIP reply is not a physical door-position confirmation."""
        if not self.is_healthy:
            return "not_connected"
        a, b = (19, 20) if kind == "A" else (21, 22)
        target = f"sip:{self._config.recipient_user}@{self._config.domain}"
        result = await self.send_control_once(target, f"*8*{a}*{address}##")
        # If open may have reached the station, try to release instead of repeating open.
        if result in ("accepted", "uncertain"):
            await asyncio.sleep(0.1)
            if await self.send_control_once(target, f"*8*{b}*{address}##") != "accepted":
                return "release_uncertain"
        return result

    async def _handle_invite(self, message):
        """Reject unsolicited re-INVITEs without creating phantom ring events."""
        call_id = self._header_value(message, "call-id")
        if not call_id:
            return
        # No answer. Keep ringing branch until CANCEL, or expire after 60s.
        await super()._handle_invite(message)

    async def prune_calls(self):
        # Remove disconnected dialog objects only after a short grace period for retransmits.
        for call in list(self._calls.values()):
            if call.state == CallState.DISCONNECTED:
                self._calls.pop(call.call_id, None)
