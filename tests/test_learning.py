import asyncio
import datetime as dt
import time
import unittest
from unittest.mock import AsyncMock, patch, PropertyMock
from bridge.learn import parse_candidate, LearnObserver
from bridge.runtime import Bridge
from bridge.sip import SafeSIP
from bridge.vendor.sip_client import SIPClient
from test_python import FakePipe, FakeSIP, KEY, LOCKS, command


def packet(body="*8*19*20##", method="MESSAGE", ctype="text/plain", length=None):
    if length is None:
        length = len(body.encode())
    return f"{method} sip:test@example.invalid SIP/2.0\r\nFrom: <sip:private@example.invalid>\r\nCSeq: 1 {method}\r\nContent-Type: {ctype}\r\nContent-Length: {length}\r\n\r\n{body}"


class ParseTest(unittest.TestCase):
    def test_exact_address_type_and_phase(self):
        for command_id, typ, phase in [(19,'A','open'),(20,'A','release'),(21,'B','open'),(22,'B','release')]:
            self.assertEqual(parse_candidate(packet(f"*8*{command_id}*26##")),
                             {"address":'26',"type":typ,"phase":phase})

    def test_reject_ambiguous_or_unrelated_payloads(self):
        for p in (packet("*8*19*20## *8*19*21##"), packet("call=123"),
                  packet("*8*99*20##"), packet("*8*19*1234567##"),
                  packet("*8*19*0020##"),packet(ctype="application/json"),
                  packet(length=0),packet(method="INVITE"),
                  packet().replace("MESSAGE sip:test@example.invalid SIP/2.0","SIP/2.0 200 OK"),
                  packet().replace("CSeq: 1 MESSAGE","CSeq: 1 NOTIFY"),
                  packet().replace("Content-Length: 10","Content-Length: 10\r\nContent-Length: 10"),
                  packet().replace("From: <sip:private@example.invalid>", "From: *8*19*99##").replace("*8*19*20##","not-a-match")):
            self.assertIsNone(parse_candidate(p), p)

    def test_mime_and_request_variants(self):
        self.assertEqual(parse_candidate(packet(method="INFO",ctype="application/x-openwebnet"))["address"],"20")
        self.assertEqual(parse_candidate(packet(method="NOTIFY",ctype="text/plain; charset=UTF-8"))["type"],"A")


class LearnTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.published = []
        self.now = 0.0
        self.ob = LearnObserver(True, lambda p,v:self.published.append((p,v)), asyncio.get_running_loop(), clock=lambda:self.now, window=120)

    async def asyncTearDown(self):
        self.ob.finish("stopped")

    async def test_no_collection_before_start_or_after_timeout(self):
        self.ob.observe(packet())
        self.assertEqual(self.published,[])
        self.assertTrue(self.ob.start(True))
        self.now=121
        self.ob.observe(packet())
        self.assertFalse(self.ob.active)
        self.assertEqual(self.published[-1],("learn/status","timeout_no_match"))

    async def test_candidate_dual_phase_and_no_raw_contents(self):
        self.ob.start(True)
        self.ob.observe(packet())
        self.ob.observe(packet("*8*20*20##"))
        self.assertEqual(self.ob.candidates[("20","A")]["seen_open"],True)
        self.assertEqual(self.ob.candidates[("20","A")]["seen_release"],True)
        self.assertNotIn("private@example.invalid",repr(self.published))
        self.assertNotIn("*8*19",repr(self.published))
        self.ob.expire()
        self.assertEqual(self.published[-1],("learn/status","candidate_received"))

    async def test_conflict_clears_single_candidate(self):
        self.ob.start(True)
        self.ob.observe(packet())
        self.ob.observe(packet("*8*21*22##"))
        self.assertEqual(self.published[-3:], [("learn/address",""),("learn/type",""),("learn/status","conflicting_candidates")])

    async def test_disabled_and_offline(self):
        self.ob.enabled=False
        self.assertFalse(self.ob.start(True))
        self.assertFalse(self.ob.active)
        self.ob.enabled=True
        self.assertFalse(self.ob.start(False))
        self.assertEqual(self.published[-1],("learn/status","offline"))

    async def test_bounded_and_no_reset_by_repeated_start(self):
        self.ob.start(True)
        self.ob.observe(packet("irrelevant"))
        self.assertFalse(self.ob.start(True))
        self.assertEqual(self.ob.received,1)
        for _ in range(99): self.ob.observe(packet("irrelevant"))
        self.assertFalse(self.ob.active)
        self.assertEqual(self.ob.received,100)
        self.assertEqual(self.published[-1],("learn/status","limit_reached"))
        self.ob.observe(packet())
        self.assertEqual(self.ob.received,100)

    async def test_bridge_never_unlocks_during_learning_even_if_config_misconfigured(self):
        cfg={'topic_prefix':'bticino/300x','unlock_enabled':True,'learn_enabled':True,'command_secret':KEY.hex(),'locks':LOCKS}
        b=Bridge(cfg,None,dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=90),transport_factory=FakePipe,sip_factory=FakeSIP)
        b.on_pipe_connect();b.sip_ready=True
        b.learn_start()
        b.sip.learn_observer(packet())
        b.on_command(command(int(time.time()*1000)),False)
        b.sip.unlock_once.assert_not_awaited()
        self.assertFalse(b.cfg['unlock_enabled'])
        self.assertIn(("learn/address","20",True),b.pipe.published)
        b.learn_stop()

    async def test_sip_observation_does_not_send_new_request(self):
        # The existing protocol handler still produces its normal SIP response;
        # the observer performs no extra send and receives only delivered traffic.
        s=SafeSIP.__new__(SafeSIP)
        observed=[]
        s.learn_observer=observed.append
        with patch.object(SIPClient,"is_healthy",new_callable=PropertyMock,return_value=True), patch.object(SIPClient,"_handle_request",new_callable=AsyncMock) as parent:
            p=packet()
            await s._handle_request(p)
            self.assertEqual(observed,[p])
            parent.assert_awaited_once_with(p)
