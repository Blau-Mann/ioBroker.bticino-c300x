"""Configuration, private state and enrollment of the additional SIP device."""
import dataclasses
import datetime as dt
import getpass
import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from .vendor.bticino_api import BticinoApi, BticinoProvisioningError
from .vendor.sip_client import SIPConfig
from .vendor.const import DEFAULT_SIP_SERVER, DEFAULT_SIP_PORT


class ConfigError(ValueError):
    pass


def private_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_json(path: Path, private=False):
    if private and path.stat().st_mode & 0o077:
        raise ConfigError(f"Datei {path.name} ist nicht privat. chmod 600 {path.name}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ConfigError("JSON-Objekt erwartet")
    return value


class SelectAPI(BticinoApi):
    """Prevent the upstream client from silently selecting the wrong installation."""
    def __init__(self, email, password, plant=None, gateway=None):
        super().__init__(email, password, prj_name="C3X")
        self.plant = plant
        self.gateway = gateway

    @staticmethod
    def _select(items, field, wanted):
        valid = [item for item in items if item.get(field) not in (None, "")]
        if wanted is not None:
            valid = [i for i in valid if str(i[field]) == wanted]
        if len(valid) != 1:
            raise BticinoProvisioningError(f"{field}: {len(valid)} Treffer; erst discover ausführen und gezielt auswählen")
        return valid

    async def get_plants(self):
        return self._select(await super().get_plants(), "PlantId", self.plant)

    async def get_gateways(self, plant_id):
        return self._select(await super().get_gateways(plant_id), "GatewayId", self.gateway)


def load_sip(cfg, state_path):
    data = read_json(state_path, private=True)
    if data["device_name"] != cfg["device_name"]:
        raise ConfigError("Registrierung gehört zu anderem Gerätenamen")
    expiry = dt.datetime.fromisoformat(data["cert_expiry"])
    if expiry <= dt.datetime.now(dt.timezone.utc):
        raise ConfigError("SIP-Zertifikat abgelaufen. renew ausführen.")
    if not re.fullmatch(r"[a-zA-Z0-9.-]+\.bs\.iotleg\.com", data["sip_domain"]):
        raise ConfigError("Unerwartete SIP-Domain")
    return SIPConfig(server=DEFAULT_SIP_SERVER, port=DEFAULT_SIP_PORT,
        username=data["sip_username"], password=data["sip_password"], domain=data["sip_domain"],
        gateway_address=data["gateway_id"], client_cert=data["client_cert"], client_key=data["client_key"],
        ca_cert=data["ca_cert"], recipient_user="c300x"), expiry
