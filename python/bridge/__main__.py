"""ioBroker worker; reads one initialization and signed commands on private stdin."""
import asyncio
import dataclasses
import datetime as dt
import hashlib
import json
import logging
import os
import re
import signal
import sys
from pathlib import Path

LOG = logging.getLogger("worker")


def event(kind, **fields):
    print(json.dumps({"event": kind, **fields}, separators=(",", ":")), flush=True)


# Report dependency errors on the structured, non-sensitive stdout channel.
# This runs before any cloud login or credential handling.
def check_runtime():
    if sys.version_info < (3, 11):
        event("fatal", code="python_3_11_required")
        raise SystemExit(2)
    for dependency in ("aiohttp", "cryptography"):
        try:
            __import__(dependency)
        except ImportError:
            event("fatal", code=f"python_dependency_missing:{dependency}")
            raise SystemExit(2)
        except Exception:
            event("fatal", code=f"python_dependency_load_failed:{dependency}")
            raise SystemExit(2)


if __name__ == "__main__":
    check_runtime()
try:
    from .config import ConfigError, SelectAPI, BticinoApi, private_json, read_json, load_sip
    from .runtime import Bridge
    from .local import LocalBridge, credentials
except Exception as exc:
    if __name__ == "__main__":
        event("fatal", code="worker_import_failed:" + type(exc).__name__)
        raise SystemExit(2)
    raise


async def setup(cfg):
    path = Path(cfg["state_dir"]) / "sip.json"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    email = cfg.get("email", "").strip()
    password = cfg.get("password", "")
    fingerprint = hashlib.sha256(email.lower().encode()).hexdigest()
    opts = {"device_name": cfg["device_name"]}
    if path.exists():
        data = read_json(path, private=True)
        if data.get("account_hash") != fingerprint or data.get("device_name") != cfg["device_name"]:
            raise ConfigError("account_changed: bestehende Registrierung gehört zu einem anderen Konto/Gerät")
        if cfg.get("plant_id") and data["plant_id"] != cfg["plant_id"]:
            raise ConfigError("plant_changed")
        if cfg.get("gateway_id") and data["gateway_id"] != cfg["gateway_id"]:
            raise ConfigError("gateway_changed")
        expiry = dt.datetime.fromisoformat(data["cert_expiry"])
        if cfg.get("auto_renew") and (expiry - dt.datetime.now(dt.timezone.utc)).total_seconds() < 30 * 86400:
            if not password:
                raise ConfigError("password_required_for_renewal")
            event("message", code="certificate_renewal")
            async with BticinoApi(email, password, prj_name="C3X") as api:
                cert, key, ca, expiry = await api.renew_certificate(data["sip_account"])
            data.update(client_cert=cert, client_key=key, ca_cert=ca, cert_expiry=expiry.isoformat())
            private_json(path, data)
    else:
        if not cfg.get("provision"):
            raise ConfigError("provisioning_not_enabled")
        if not email or not password:
            raise ConfigError("credentials_required")
        event("message", code="registering_additional_device")
        async with SelectAPI(email, password, plant=cfg.get("plant_id") or None,
                             gateway=cfg.get("gateway_id") or None) as api:
            result = await api.provision_device(device_name=cfg["device_name"])
        data = dataclasses.asdict(result)
        data.update(cert_expiry=result.cert_expiry.isoformat(), device_name=cfg["device_name"], account_hash=fingerprint)
        private_json(path, data)
    return load_sip(opts, path)


async def stdin_reader():
    reader = asyncio.StreamReader(limit=65536)
    protocol = asyncio.StreamReaderProtocol(reader)
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin.buffer)
    return reader, transport


async def run():
    reader, transport = await stdin_reader()
    service = None
    reader_task = None
    try:
        line = await asyncio.wait_for(reader.readline(), timeout=15)
        init = json.loads(line)
        if init.get("action") != "init":
            raise ConfigError("missing_init")
        cfg = init["config"]
        if not re.fullmatch(r"ioBroker-C300X-[A-Za-z0-9_-]{1,48}", cfg["device_name"]):
            raise ConfigError("invalid_device_name")
        if not re.fullmatch(r"[a-f0-9]{64}", cfg["secret"]):
            raise ConfigError("invalid_pipe_secret")
        mode = cfg.get("mode", "cloud")
        if mode not in ("cloud", "hybrid", "hybridCloud", "local"):
            raise ConfigError("invalid_mode")
        learn_enabled = cfg.get("learn_enabled") is True
        if mode == "cloud":
            locks = {}
            enabled = cfg.get("unlock_enabled") is True and not learn_enabled
            if enabled:
                address, kind = cfg.get("lock_address", ""), cfg.get("lock_type", "")
                if not isinstance(address, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", address) or kind not in ("A", "B"):
                    raise ConfigError("unconfirmed_lock_address_or_type")
                locks["haustuer"] = {"address": int(address), "type": kind}
            sip, expiry = await setup(cfg)
            service = Bridge({"topic_prefix": "bticino/300x", "unlock_enabled": enabled,
                              "command_secret": cfg["secret"], "locks": locks, "learn_enabled": learn_enabled,
                              "answering_enabled": cfg.get("answering_enabled") is True and not learn_enabled}, sip, expiry)
        else:
            host, key, identity = None, None, None
            try:
                host, key, identity = await asyncio.wait_for(credentials(cfg), 30)
            except Exception:
                if mode == "local":
                    raise
                event("message", code="local_setup_failed_cloud_continues")
            sip, expiry = None, None
            if mode in ("hybrid", "hybridCloud"):
                try:
                    sip, expiry = await asyncio.wait_for(setup(cfg), 30)
                except Exception:
                    event("message", code="cloud_setup_failed_local_continues")
            if host is None and sip is None:
                raise ConfigError("cloud_and_local_setup_failed")
            try:
                service = LocalBridge(cfg, host, key, identity, sip, expiry)
            except ConfigError as exc:
                if sip is None or host is None or str(exc) == "unconfirmed_lock_address_or_type":
                    raise
                # A corrupt local profile cannot prevent a separately authorized cloud opener.
                event("message", code="local_profile_failed_cloud_continues")
                service = LocalBridge(cfg, None, None, None, sip, expiry)
        # Do not keep the main-account password after initial setup/renewal.
        cfg["password"] = ""
        cfg["local_password"] = ""
        del init, cfg, line
        for sig in (signal.SIGINT, signal.SIGTERM):
            asyncio.get_running_loop().add_signal_handler(sig, service.stop_event.set)

        async def commands():
            while not service.stop_event.is_set():
                raw = await reader.readline()
                if not raw:
                    service.stop_event.set()
                    return
                try:
                    message = json.loads(raw)
                    if message.get("action") == "stop":
                        service.stop_event.set()
                        return
                    if message.get("action") == "unlock" and not service.stop_event.is_set():
                        service.on_command(json.dumps(message["request"]).encode(), False)
                    if message.get("action") == "answering_machine" and not service.stop_event.is_set():
                        service.on_answering_command(json.dumps(message["request"]).encode(), False)
                    if message.get("action") == "learn_start":
                        service.learn_start()
                    if message.get("action") == "learn_stop":
                        service.learn_stop()
                    if message.get("action") == "local_learn" and isinstance(service, LocalBridge):
                        service.local_action(message.get("kind"))
                except (ValueError, KeyError, AttributeError, TypeError):
                    event("message", code="invalid_pipe_message")

        reader_task = asyncio.create_task(commands())
        event("ready")
        await service.run()
    finally:
        if reader_task:
            reader_task.cancel()
            await asyncio.gather(reader_task, return_exceptions=True)
        transport.close()


def main():
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("bridge.vendor").setLevel(logging.CRITICAL)
    try:
        asyncio.run(run())
    except ConfigError as exc:
        event("fatal", code=str(exc))
        raise SystemExit(2)
    except Exception as exc:
        # Never output secrets, response bodies, SIP headers or stack traces to the admin log.
        event("fatal", code=type(exc).__name__)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
