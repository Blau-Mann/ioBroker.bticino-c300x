import asyncio
import datetime as dt
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock
from bridge.guard import CommandGuard, CommandError, command_signature
from bridge.runtime import Bridge
from bridge.vendor.sip_client import CallState
from bridge.sip import SafeSIP

KEY = bytes.fromhex('ab' * 32)
TOPIC = 'bticino/300x/unlock/request'
RID = '12' * 16
LOCKS = {'haustuer': {'address': 20, 'type': 'A'}}


def command(stamp, rid=RID, mac=None, lock='haustuer'):
    return json.dumps({'id': rid, 'issued_at': stamp, 'lock': lock,
        'mac': mac or command_signature(KEY, TOPIC, rid, stamp, lock)}).encode()


class TestGuard(unittest.TestCase):
    def setUp(self):
        self.g = CommandGuard(KEY, TOPIC, LOCKS, True)
        self.now = self.g.accept_after + 100

    def test_valid_and_duplicate(self):
        self.assertEqual(self.g.validate(command(self.now), False, self.now)['id'], RID)
        with self.assertRaisesRegex(CommandError, 'duplicate'):
            self.g.validate(command(self.now), False, self.now)

    def test_bad_mac(self):
        with self.assertRaisesRegex(CommandError, 'invalid_signature'):
            self.g.validate(command(self.now, mac='0'*64), False, self.now)

    def test_retained(self):
        with self.assertRaisesRegex(CommandError, 'retained'):
            self.g.validate(command(self.now), True, self.now)

    def test_stale(self):
        with self.assertRaisesRegex(CommandError, 'stale'):
            self.g.validate(command(self.now-20000), False, self.now)

    def test_future(self):
        with self.assertRaisesRegex(CommandError, 'future'):
            self.g.validate(command(self.now+1), False, self.now)

    def test_disabled(self):
        self.g.enabled = False
        with self.assertRaisesRegex(CommandError, 'disabled'):
            self.g.validate(command(self.now), False, self.now)

    def test_unknown_lock(self):
        with self.assertRaisesRegex(CommandError, 'unknown_lock'):
            self.g.validate(command(self.now, lock='garage'), False, self.now)

    def test_invalid_payload(self):
        for p in (b'true', b'{}', b''):
            with self.assertRaises(CommandError):
                self.g.validate(p, False, self.now)

    def test_after_reconnect(self):
        self.g.accept_after = self.now+1
        with self.assertRaisesRegex(CommandError, 'stale'):
            self.g.validate(command(self.now), False, self.now+10)

    def test_cooldown(self):
        self.g.validate(command(self.now), False, self.now)
        with self.assertRaisesRegex(CommandError, 'cooldown'):
            self.g.validate(command(self.now+100, rid='34'*16), False, self.now+100)


class FakePipe:
    def __init__(self, *_): self.published = []
    def publish(self, part, value, retain=True): self.published.append((part, value, retain))


class FakeSIP:
    def __init__(self, config, **callbacks):
        self.callbacks = callbacks
        self.is_healthy = True
        self.unlock_once = AsyncMock(return_value='accepted')
        self._calls = {}


class TestBridge(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        cfg = {'topic_prefix':'bticino/300x','unlock_enabled':True,'command_secret':KEY.hex(),'locks':LOCKS}
        self.b = Bridge(cfg, None, dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=90), transport_factory=FakePipe, sip_factory=FakeSIP)
        self.b.on_pipe_connect()
        self.b.sip_ready=True

    async def asyncTearDown(self):
        for t in self.b.ring_tasks: t.cancel()
        await asyncio.gather(*self.b.ring_tasks, return_exceptions=True)

    async def test_ring_and_cancel(self):
        call = SimpleNamespace(call_id='call-1', is_outgoing=False)
        self.b.on_ring(call)
        self.b.on_ring(call)
        self.b.on_call_state(call, CallState.DISCONNECTED)
        events = [i for i in self.b.pipe.published if i[0]=='ring/event']
        self.assertEqual(len(events), 1)
        self.assertFalse(events[0][2])
        self.assertEqual(self.b.pipe.published[-1], ('ring/active',False,True))

    async def test_signed_unlock(self):
        self.b.on_command(command(int(time.time()*1000)), False)
        await self.b.unlock_task
        self.b.sip.unlock_once.assert_awaited_once_with(20, 'A')
        self.assertEqual(self.b.pipe.published[-1][1]['status'], 'accepted')

    async def test_no_unlock_offline(self):
        self.b.sip_ready=False
        self.b.on_command(command(int(time.time()*1000)), False)
        self.b.sip.unlock_once.assert_not_awaited()
        self.assertEqual(self.b.pipe.published[-1][1]['status'], 'offline')

    async def test_no_unlock_retained(self):
        self.b.on_command(command(int(time.time()*1000)), True)
        self.b.sip.unlock_once.assert_not_awaited()


class TestSIP(unittest.IsolatedAsyncioTestCase):
    async def test_uncertain_open_only_release(self):
        s=SimpleNamespace(is_healthy=True, _config=SimpleNamespace(recipient_user='c300x',domain='example'), send_control_once=AsyncMock(side_effect=['uncertain','accepted']))
        r=await SafeSIP.unlock_once(s,20,'A')
        self.assertEqual(r,'uncertain')
        self.assertEqual([x.args[1] for x in s.send_control_once.await_args_list], ['*8*19*20##','*8*20*20##'])

    async def test_rejected_does_not_repeat(self):
        s=SimpleNamespace(is_healthy=True, _config=SimpleNamespace(recipient_user='c300x',domain='example'), send_control_once=AsyncMock(return_value='rejected_403'))
        self.assertEqual(await SafeSIP.unlock_once(s,20,'A'),'rejected_403')
        s.send_control_once.assert_awaited_once()


if __name__ == '__main__': unittest.main()

class TestWorkerPipe(unittest.TestCase):
    def test_worker_refuses_to_provision_without_opt_in(self):
        import tempfile, subprocess, sys, os
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            cfg = {'state_dir': str(Path(d)/'state'), 'device_name':'ioBroker-C300X-0',
                   'secret': 'ab'*32, 'unlock_enabled':False, 'email':'example.invalid', 'provision':False}
            root = Path(__file__).resolve().parents[1] / 'python'
            result = subprocess.run([sys.executable,'-m','bridge'],cwd=root,
                input=json.dumps({'action':'init','config':cfg})+'\n',text=True,capture_output=True,timeout=10)
            self.assertEqual(result.returncode,2)
            self.assertEqual(json.loads(result.stdout)['code'],'provisioning_not_enabled')
            self.assertFalse((Path(d)/'state'/'sip.json').exists())
