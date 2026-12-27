"""Offline-only local gateway simulation; never touches a real installation."""
import asyncio
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bridge.config import ConfigError, private_json
from bridge.local import (ACK, Session, AuthError, Learner, local_host,
                          load_profile, credentials, LocalBridge, ring_frame, valid_signature,
                          ring_signatures, MAX_RING_SIGNATURES)


def enc(hexstr):
    return "".join("%02d" % int(x, 16) for x in hexstr)


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


class FakeGateway:
    def __init__(self, wrong_proof=False):
        self.wrong_proof = wrong_proof
        self.commands, self.sessions = [], []
        self.done = asyncio.Event()
        self.server = None

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        original = asyncio.open_connection
        async def open_fake(host, port, **kwargs):
            assert host == "192.168.99.99" and port == 20000
            return await original("127.0.0.1", self.port, **kwargs)
        self.patch = patch("bridge.local.asyncio.open_connection", open_fake)
        self.patch.start()
        return self

    async def __aexit__(self, *_):
        self.patch.stop()
        self.server.close()
        await self.server.wait_closed()

    async def handle(self, r, w):
        async def read():
            return (await r.readuntil(b"##")).decode()
        async def send(frame):
            w.write(frame.encode())
            await w.drain()
        try:
            # Exercise partial greeting and multiple frames in one TCP write.
            await send("*#")
            await send("*1##")
            mode = await read()
            self.sessions.append(mode)
            await send("*98*2##")
            assert await read() == ACK
            ra = "0123456789abcdef" * 4
            await send("*#" + enc(ra) + "##")
            challenge = await read()
            rb_enc, proof = challenge[2:-2].split("*")
            rb = "".join("%x" % int(rb_enc[i:i+2]) for i in range(0, len(rb_enc), 2))
            kab = sha("test-key")
            assert proof == enc(sha(ra + rb + "736F70653E" + "636F70653E" + kab))
            await send("*#" + enc("0"*64 if self.wrong_proof else sha(ra + rb + kab)) + "##")
            if self.wrong_proof:
                return
            assert await read() == ACK
            assert mode == "*99*1##", "OpenWebNet must never start a command session"
            await send("*7*123*2##*8*19*42##")
            return
        except (OSError, EOFError):
            pass
        finally:
            w.close()
            await w.wait_closed()
            self.done.set()


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_authenticated_monitor_frames(self):
        async with FakeGateway() as fake:
            s = await Session.connect("192.168.99.99", "test-key")
            self.assertEqual(await s.read(), "*7*123*2##")
            self.assertEqual(await s.read(), "*8*19*42##")
            await s.close()
            self.assertEqual(fake.sessions, ["*99*1##"])
            self.assertEqual(fake.commands, [])

    async def test_bad_gateway_proof(self):
        async with FakeGateway(wrong_proof=True) as fake:
            with self.assertRaises(AuthError):
                await Session.connect("192.168.99.99", "test-key")
            self.assertEqual(fake.commands, [])



# Synthetic addresses/parameters, same observed event envelopes. No installation
# identifiers or captured customer data are kept in test fixtures.
EXTENDED_RING = ("*7*58#14#3#4#5*##", "*7*59#14#3#4*##",
                 "*8*1#13#7*19##", "*8*9#13#7*419##")
BACKGROUND_STATUS = ("*#7**31#7#0*80##", "*#7**31#7*80##",
                     "*#8**35*0*0*0##", "*#8**35*1*0*0##",
                     "*#8**35*2*0*0##", "*#8**41*80##")
# Synthetic alternative, not a claim about actual silent-mode firmware messages.
ALT_RING = ("*8*1#13#7*19##", "*8*9#13#7*519##")


class ExtendedRingTests(unittest.TestCase):
    def test_exact_extended_envelopes(self):
        for frame in EXTENDED_RING:
            self.assertTrue(ring_frame(frame), frame)
        self.assertTrue(valid_signature(list(EXTENDED_RING)))

    def test_generic_status_and_command_frames_excluded(self):
        for frame in (*BACKGROUND_STATUS, "*8*19*42##", "*8*20*42##",
                      "*8*19#13#7*19##", "*8*1#15#7*19##", "*8*1#13#7*19*8##",
                      "*7*58#14#3#4*##", "*7*58#14#3#4#5*1##",
                      "*#*1##", "*99*1##", "*8*1#13#1234567*19##"):
            self.assertFalse(ring_frame(frame), frame)


class LearningTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.states, self.saved, self.profile = [], [], {}
        self.learn = Learner(self.profile, lambda p,v:self.states.append((p,v)),
                             lambda p:self.saved.append(p), asyncio.get_running_loop(), True)
    async def asyncTearDown(self):
        self.learn.cancel()
    def sample(self, *frames):
        self.learn.capture()
        for f in frames:
            self.learn.observe(f)
        self.learn.finish()

    def learn_variant(self, kind, frames):
        self.learn.begin(kind, append_variant=True)
        self.learn.ready_first()
        self.sample(*frames)
        self.sample(*reversed(frames))

    async def test_add_ring_variant_preserves_original_and_door(self):
        self.profile.update(apartment=sorted(EXTENDED_RING), door={"address":"42","type":"A"})
        self.learn_variant("apartment", ALT_RING)
        self.assertEqual(self.learn.phase, "confirm_candidate")
        self.assertEqual(len(ring_signatures(self.profile, "apartment")), 1)
        self.learn.confirm()
        self.assertEqual(ring_signatures(self.profile, "apartment"), [sorted(EXTENDED_RING), sorted(ALT_RING)])
        self.assertEqual(self.profile["door"], {"address":"42","type":"A"})

    async def test_identical_variant_deduplicates(self):
        self.profile["apartment"] = list(EXTENDED_RING)
        self.learn_variant("apartment", EXTENDED_RING)
        self.learn.confirm()
        self.assertEqual(len(ring_signatures(self.profile,"apartment")),1)

    async def test_variant_conflicts_against_other_alternatives(self):
        self.profile.update(front=["*7*123*2##"], front_variants=[list(ALT_RING)], apartment=list(EXTENDED_RING))
        self.learn_variant("apartment", ALT_RING)
        self.assertEqual(self.learn.phase,"no_unique_match")
        self.assertEqual(self.learn.sample_reason,"conflicting_ring_signature")
        self.learn.confirm()
        self.assertEqual(self.saved,[])

    async def test_new_variant_limit_and_cancel_preserve_original(self):
        self.profile.update(apartment=["*7*100*2##"], apartment_variants=[[f"*7*{i}*2##"] for i in range(101,100+MAX_RING_SIGNATURES)])
        self.learn_variant("apartment", ALT_RING)
        self.assertEqual(self.learn.sample_reason,"variant_limit_reached")
        self.learn.confirm()
        self.assertEqual(len(ring_signatures(self.profile,"apartment")),MAX_RING_SIGNATURES)
        self.assertEqual(self.saved,[])

    async def test_replace_clears_variants_only_when_confirmed(self):
        self.profile.update(apartment=list(EXTENDED_RING), apartment_variants=[list(ALT_RING)])
        self.learn.begin("apartment")
        self.learn.ready_first()
        self.sample("*7*123*2##")
        self.sample("*7*123*2##")
        self.assertEqual(len(ring_signatures(self.profile,"apartment")),2)
        self.learn.confirm()
        self.assertEqual(self.profile,{"apartment":["*7*123*2##"]})

    async def test_ignored_frames_count_does_not_make_candidate(self):
        self.learn.begin("apartment", append_variant=True)
        self.learn.ready_first()
        self.sample(*BACKGROUND_STATUS)
        self.assertEqual(self.learn.sample_ignored,len(BACKGROUND_STATUS))
        self.assertEqual(self.learn.sample_reason,"no_ring_frames")
        self.assertEqual(self.learn.sample_frames,0)
        self.assertEqual(self.saved,[])
    async def test_extended_floor_call_two_samples_ignores_status(self):
        self.learn.begin("apartment")
        self.learn.ready_first()
        self.sample(*EXTENDED_RING, *BACKGROUND_STATUS)
        self.assertEqual(self.learn.phase, "ready_sample2")
        self.sample(*reversed(EXTENDED_RING), *BACKGROUND_STATUS)
        self.assertEqual(self.learn.phase, "confirm_candidate")
        self.assertEqual(self.learn.candidate, sorted(EXTENDED_RING))
        self.assertEqual(len(self.learn.candidate), 4)
        self.learn.confirm()
        self.assertEqual(self.profile["apartment"], sorted(EXTENDED_RING))

    async def test_extended_floor_call_conflict_rejected(self):
        self.learn.begin("apartment")
        self.learn.ready_first()
        self.sample(*EXTENDED_RING)
        self.sample(*EXTENDED_RING[:-1], "*8*9#13#8*419##")
        self.assertEqual(self.learn.phase, "samples_differ")
        self.assertEqual(self.saved, [])

    async def test_two_samples_and_confirmation(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##", "*8*20*42##")
        self.assertEqual(self.learn.phase, "ready_sample2")
        self.sample("*8*19*42##", "*8*20*42##")
        self.assertEqual(self.learn.phase,"confirm_candidate")
        self.assertEqual(self.saved,[])
        self.learn.confirm()
        self.assertEqual(self.profile,{"door":{"address":"42","type":"A"}})
    async def test_conflict_does_not_save(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        self.sample("*8*19*43##","*8*20*43##")
        self.assertEqual(self.learn.phase,"samples_differ")
        self.learn.confirm()
        self.assertEqual(self.saved,[])
    async def test_baseline_door_activity_rejects(self):
        self.learn.begin("door")
        self.learn.observe("*8*19*42##")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        self.assertEqual(self.learn.phase,"no_unique_match")
    async def test_partial_pair_rejects(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##")
        self.assertEqual(self.learn.phase,"no_unique_match")
    async def test_ring_signatures_and_conflict(self):
        self.learn.begin("front")
        self.learn.observe("*7*33*1##")
        self.learn.ready_first()
        self.sample("*7*33*1##","*7*123*2##")
        self.sample("*7*123*2##","*7*33*1##")
        self.learn.confirm()
        self.assertEqual(self.profile["front"],["*7*123*2##"])
        self.learn.begin("apartment")
        self.learn.ready_first()
        self.sample("*7*123*2##","*7*567*2##")
        self.assertEqual(self.learn.phase,"no_unique_match")
    async def test_retry_empty_second_preserves_first(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        self.sample()
        self.assertEqual(self.learn.phase,"ready_sample2")
        self.assertEqual(self.learn.sample_reason,"no_door_frames")
        self.assertEqual(self.learn.first,{"address":"42","type":"A"})
        self.assertEqual(self.saved,[])
        self.learn.confirm()
        self.assertEqual(self.saved,[])
        self.sample("*8*19*42##","*8*20*42##")
        self.learn.confirm()
        self.assertEqual(self.profile["door"],{"address":"42","type":"A"})
    async def test_retry_missing_release_preserves_first(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        self.sample("*8*19*42##")
        self.assertEqual(self.learn.phase,"ready_sample2")
        self.assertEqual(self.learn.sample_reason,"missing_release")
        self.assertEqual(self.learn.sample_frames,1)
    async def test_partial_conflicting_second_discarded(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        self.sample("*8*19*43##")
        self.assertEqual(self.learn.phase,"samples_differ")
        self.assertIsNone(self.learn.first)
    async def test_second_retry_limit(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        for _ in range(self.learn.MAX_SECOND_RETRIES):
            self.sample()
            self.assertEqual(self.learn.phase,"ready_sample2")
        self.sample()
        self.assertEqual(self.learn.phase,"no_unique_match")
        self.assertIsNone(self.learn.first)
    async def test_contiguous_duplicates_are_one_pair(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*19*42##","*8*20*42##","*8*20*42##")
        self.assertEqual(self.learn.phase,"ready_sample2")
        self.sample("*8*19*42##","*8*20*42##")
        self.assertEqual(self.learn.phase,"confirm_candidate")
    async def test_second_activation_not_accepted(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##","*8*19*42##","*8*20*42##")
        self.assertEqual(self.learn.phase,"no_unique_match")
        self.assertEqual(self.learn.sample_reason,"repeated_or_ambiguous_frames")
    async def test_longer_window_is_30_seconds(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.learn.capture()
        self.assertAlmostEqual(self.learn.timer.when()-asyncio.get_running_loop().time(),30,delta=0.1)
    async def test_disconnect_discards_candidate(self):
        self.learn.begin("door")
        self.learn.ready_first()
        self.sample("*8*19*42##","*8*20*42##")
        self.sample("*8*19*42##","*8*20*42##")
        self.learn.cancel("offline")
        self.learn.confirm()
        self.assertEqual(self.saved,[])


class ProfileTests(unittest.IsolatedAsyncioTestCase):
    async def test_variant_profile_round_trip_and_old_profile(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"local-profile.json"
            old={"apartment":list(EXTENDED_RING)}
            private_json(p,{"identity":"id","profile":old})
            self.assertEqual(load_profile(p,"id"),old)
            extended={**old,"apartment_variants":[list(ALT_RING)]}
            private_json(p,{"identity":"id","profile":extended})
            self.assertEqual(load_profile(p,"id"),extended)
            self.assertEqual(load_profile(p,"other"),{})

    async def test_invalid_or_ambiguous_alternatives_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"local-profile.json"
            for profile in (
                {"apartment_variants":[list(ALT_RING)]},
                {"apartment":list(ALT_RING),"apartment_variants":[list(reversed(ALT_RING))]},
                {"apartment":list(ALT_RING),"apartment_variants":[list(BACKGROUND_STATUS)]},
                {"front":["*7*123*2##"],"front_variants":[list(ALT_RING)],"apartment":[ALT_RING[0]]},
            ):
                private_json(p,{"identity":"id","profile":profile})
                with self.assertRaises(ConfigError):
                    load_profile(p,"id")

    async def test_alternative_signatures_match_independently_and_deduplicate(self):
        with tempfile.TemporaryDirectory() as d:
            cfg={"mode":"local","state_dir":d,"secret":"ab"*32}
            b=LocalBridge(cfg,"192.168.99.99","key","identity")
            b.profile.update(apartment=list(EXTENDED_RING), apartment_variants=[list(ALT_RING)],front=["*7*123*2##"])
            b.online=True
            states=[]
            b.publish=lambda *args: states.append(args)
            try:
                b.status()
                self.assertIn(("local/apartment_signature_count",2),states)
                for frame in ALT_RING[:-1]:
                    b.observe(frame)
                self.assertNotIn("apartment",b.last_rings)
                b.observe(ALT_RING[-1])
                self.assertIn("apartment",b.last_rings)
                for frame in EXTENDED_RING:
                    b.observe(frame)
                self.assertEqual(states.count(("ring/apartment_active",True)),1)
                # Simulate a later distinct ring, outside the existing cooldown.
                b.last_rings["apartment"] -= 4
                for frame in EXTENDED_RING:
                    b.observe(frame)
                self.assertEqual(states.count(("ring/apartment_active",True)),2)
                self.assertNotIn("front",b.last_rings)
                b.observe("*7*123*2##")
                self.assertIn("front",b.last_rings)
            finally:
                for timer in b.ring_timers.values():
                    timer.cancel()

    async def test_manual_key_and_profile_binding(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = {"state_dir":d,"local_host":"192.168.99.99","local_password":"example","device_name":"ioBroker-C300X-0"}
            host, key, identity = await credentials(cfg)
            p = Path(d)/"local-profile.json"
            profile={"door":{"address":"42","type":"A"}}
            private_json(p,{"identity":identity,"profile":profile})
            self.assertEqual(load_profile(p,identity),profile)
            self.assertEqual(load_profile(p,"changed"),{})
            cfg["local_host"]="192.168.99.98"
            self.assertNotEqual((await credentials(cfg))[2],identity)
    async def test_local_monitor_never_unlocks_and_matching_rings(self):
        with tempfile.TemporaryDirectory() as d:
            cfg={"state_dir":d,"secret":"ab"*32,"local_unlock_enabled":True}
            b=LocalBridge(cfg,"192.168.99.99","key","identity")
            b.online=True
            states=[]
            b.publish=lambda *args: states.append(args)
            b.on_command(b"{}", False)
            self.assertEqual(states[-1][1]["status"],"unlock_disabled")
            b.profile.update(door={"address":"42","type":"A"},front=["*7*10*2##"],apartment=["*7*11*2##"])
            b.on_command(b"{}", False)
            self.assertEqual(states[-1][1]["status"],"unlock_disabled")
            b.observe("*7*11*2##")
            self.assertIn("apartment",b.last_rings)
            self.assertNotIn("front",b.last_rings)
            for timer in b.ring_timers.values():
                timer.cancel()
    async def test_extended_floor_call_runtime_requires_complete_signature(self):
        with tempfile.TemporaryDirectory() as d:
            cfg={"mode":"local","state_dir":d,"secret":"ab"*32}
            b=LocalBridge(cfg,"192.168.99.99","key","identity")
            b.online=True
            b.profile["apartment"]=list(EXTENDED_RING)
            states=[]
            b.publish=lambda *args: states.append(args)
            try:
                for frame in BACKGROUND_STATUS:
                    b.observe(frame)
                self.assertEqual(b.last_rings,{})
                for frame in EXTENDED_RING[:-1]:
                    b.observe(frame)
                self.assertEqual(b.last_rings,{})
                b.observe(EXTENDED_RING[-1])
                self.assertIn("apartment",b.last_rings)
                self.assertNotIn("front",b.last_rings)
                self.assertIn(("ring/apartment_active",True),states)
                self.assertFalse(any(x[0]=="ring/front_active" for x in states))
                for frame in EXTENDED_RING:
                    b.observe(frame)
                self.assertEqual(states.count(("ring/apartment_active",True)),1)
            finally:
                for timer in b.ring_timers.values():
                    timer.cancel()
    async def test_cloud_routing_and_status_independent_of_local(self):
        with tempfile.TemporaryDirectory() as d, patch("bridge.local.Bridge") as cloud_factory:
            cfg={"mode":"hybridCloud","state_dir":d,"secret":"ab"*32,"unlock_enabled":True,
                 "lock_address":"20","lock_type":"A"}
            b=LocalBridge(cfg,None,None,None,object(),object())
            cloud=cloud_factory.return_value
            self.assertEqual(cloud_factory.call_args.args[0]["locks"],{"haustuer":{"address":20,"type":"A"}})
            states=[]
            b.publish=lambda *args: states.append(args)
            b.on_command(b"{}",False)
            self.assertEqual(states[-1][1]["status"],"cloud_offline")
            cloud.on_command.assert_not_called()
            b.cloud_online=True
            b.status()
            self.assertIn(("status/unlock_enabled",True),states)
            b.on_command(b"signed",False)
            cloud.on_command.assert_called_once_with(b"signed",False)
            b.stop_event.set()
            b.on_command(b"signed2",False)
            self.assertEqual(states[-1][1]["status"],"unlock_disabled")
            cloud.on_command.assert_called_once()
    async def test_cloud_hybrid_learning_and_legacy_never_open(self):
        for mode, learning in (("hybrid",False),("hybridCloud",True),("local",False)):
            with tempfile.TemporaryDirectory() as d, patch("bridge.local.Bridge") as cloud_factory:
                cfg={"mode":mode,"state_dir":d,"secret":"ab"*32,"unlock_enabled":True,
                     "local_unlock_enabled":True,"learn_enabled":learning,"lock_address":"20","lock_type":"A"}
                b=LocalBridge(cfg,"192.168.99.99","key","identity",object(),object())
                b.online=b.cloud_online=True
                states=[]
                b.publish=lambda *args: states.append(args)
                b.status()
                self.assertIn(("status/unlock_enabled",False),states)
                b.on_command(b"{}",False)
                self.assertEqual(states[-1][1]["status"],"unlock_disabled")
                cloud_factory.return_value.on_command.assert_not_called()
    async def test_hybrid_cloud_requires_explicit_confirmed_config(self):
        with tempfile.TemporaryDirectory() as d:
            cfg={"mode":"hybridCloud","state_dir":d,"secret":"ab"*32,"unlock_enabled":True,
                 "lock_address":"","lock_type":"A"}
            with self.assertRaises(ConfigError):
                LocalBridge(cfg,None,None,None,object(),object())
    async def test_non_private_rejected(self):
        for addr in ("127.0.0.1","8.8.8.8","example.invalid","::1","192.168.1.1:20000"):
            with self.assertRaises(ConfigError):
                local_host(addr)


class ModeStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_exact_mode_updates_are_passive_and_never_rings(self):
        frames = (
            ("*8*83#1*##", "settings/studio_mode", "on"),
            ("*8*83#0*##", "settings/studio_mode", "off"),
            ("*#8**33*0##", "settings/silent_mode", "on"),
            ("*#8**33*1##", "settings/silent_mode", "off"),
        )
        with tempfile.TemporaryDirectory() as d:
            b = LocalBridge({"mode":"local", "state_dir":d, "secret":"ab"*32},
                            "192.168.99.99", "key", "identity")
            b.profile.update(apartment=list(EXTENDED_RING))
            b.online = True
            states = []
            b.publish = lambda *args: states.append(args)
            with patch.object(b.learner, "observe") as learner:
                for frame, part, value in frames:
                    self.assertFalse(ring_frame(frame))
                    b.observe(frame)
                self.assertEqual(states, [(p, v) for _, p, v in frames])
                learner.assert_not_called()
            self.assertEqual(b.recent, {})
            self.assertEqual(b.last_rings, {})
            self.assertEqual(b.profile, {"apartment":list(EXTENDED_RING)})
            states.clear()
            for frame in ("*8*83#2*##", "*#8**33*2##", "*8*83#1*1##"):
                b.observe(frame)
            self.assertEqual(states, [])
            b.online = False
            b.observe(frames[0][0])
            self.assertEqual(states, [])

class AnsweringStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_observed_status_without_hardcoded_device_fields(self):
        with tempfile.TemporaryDirectory() as d:
            b=LocalBridge({"mode":"local","state_dir":d,"secret":"ab"*32},"192.168.99.99","key","identity")
            b.online=True
            states=[]
            b.publish=lambda *args: states.append(args)
            with patch.object(b.learner,"observe") as learner:
                for frame in ("*#8**40*1*0*1234*1*25##","*#8**40*0*0*5678*1*25##","*8*91*##","*8*92*##"):
                    self.assertFalse(ring_frame(frame))
                    b.observe(frame)
                self.assertEqual(states,[("settings/answering_machine","on"),("settings/answering_machine","off")])
                learner.assert_not_called()
            b.online=False
            b.observe("*#8**40*1*0*1234*1*25##")
            self.assertEqual(len(states),2)
            self.assertEqual(b.last_rings,{})

    async def test_hybrid_routing_only_after_explicit_opt_in(self):
        with tempfile.TemporaryDirectory() as d, patch("bridge.local.Bridge") as cloud_factory:
            cfg={"mode":"hybridCloud","state_dir":d,"secret":"ab"*32,"answering_enabled":True}
            b=LocalBridge(cfg,None,None,None,object(),object())
            b.cloud_online=True
            b.on_answering_command(b"request",False)
            cloud_factory.return_value.on_answering_command.assert_called_once_with(b"request",False)
            self.assertTrue(cloud_factory.call_args.args[0]["answering_enabled"])
            for mode in ("hybrid","local"):
                b=LocalBridge({**cfg,"mode":mode},None,None,None,object(),object())
                b.cloud_online=True
                b.publish=lambda *args: None
                cloud_factory.return_value.on_answering_command.reset_mock()
                b.on_answering_command(b"request",False)
                cloud_factory.return_value.on_answering_command.assert_not_called()
