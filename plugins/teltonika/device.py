"""RutOS device capabilities. Only normalized results cross the plugin boundary."""

import hashlib
import http.client
import json
import math
import os
import re
import ssl
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


def target(name, default=""):
    return os.environ.get("STORMWARDEN_PLUGIN_TARGET_" + name, default)


class APIError(Exception):
    def __init__(self, status):
        self.status = status


def connect_timed(connection, diagnostic, stage):
    start = time.monotonic()
    stage("tcp_connect")
    try:
        http.client.HTTPConnection.connect(connection)
    finally:
        diagnostic["tcp_ms"] = (time.monotonic() - start) * 1000
    if isinstance(connection, http.client.HTTPSConnection):
        start = time.monotonic()
        stage("tls_handshake")
        try:
            connection.sock = connection._context.wrap_socket(
                connection.sock, server_hostname=connection.host
            )
        finally:
            diagnostic["tls_ms"] = (time.monotonic() - start) * 1000


class Router:
    def __init__(self, capability):
        self.capability = capability
        url = urlsplit(target("URL"))
        if (
            not url.hostname
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise ValueError("invalid origin")
        if url.scheme == "https":
            context = ssl.create_default_context()
            if target("INSECURE_SKIP_VERIFY").lower() == "true":
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            self.connection = http.client.HTTPSConnection(
                url.hostname, url.port, timeout=4, context=context
            )
        elif url.scheme == "http" and target("ALLOW_INSECURE_HTTP").lower() == "true":
            self.connection = http.client.HTTPConnection(
                url.hostname, url.port, timeout=4
            )
        else:
            raise ValueError("HTTPS required")
        self.path = url.path.rstrip("/")
        self.session = Path(os.environ["STORMWARDEN_PLUGIN_STATE_DIR"]) / "session"
        self.token = target("TOKEN")
        self.diagnostics = []

    def request(self, method, path, body=None):
        start = time.monotonic()
        diagnostic = {
            "stage": "connection",
            "operation": "login" if path == "/api/login" else self.capability,
            "connection_reused": self.connection.sock is not None,
            "result": "request_failed",
        }
        self.diagnostics.append(diagnostic)

        def stage(name):
            diagnostic["stage"] = name
            diagnostic["elapsed_ms"] = (time.monotonic() - start) * 1000
            print(
                "stormwarden-diagnostics:" + json.dumps(self.diagnostics),
                file=sys.stderr,
                flush=True,
            )

        headers = {"Content-Type": "application/json"}
        if self.token and path != "/api/login":
            headers["Authorization"] = "Bearer " + self.token
        try:
            if not self.connection.sock:
                connect_timed(self.connection, diagnostic, stage)

            class TimedResponse(http.client.HTTPResponse):
                def begin(self):
                    if self.headers is None and self.fp.peek(1):
                        diagnostic["first_byte_ms"] = (time.monotonic() - start) * 1000
                    super().begin()

            self.connection.response_class = TimedResponse
            stage("write_request")
            self.connection.request(
                method, self.path + path, json.dumps(body) if body else None, headers
            )
            stage("response_headers")
            response = self.connection.getresponse()
            diagnostic["http_status"] = response.status
            stage("response_body")
            raw = response.read(1048577)
            if response.status != 200:
                diagnostic["result"] = "http_error"
                raise APIError(response.status)
            if len(raw) > 1048576:
                raise ValueError("response too large")
            data = json.loads(raw)
            if (
                data.get("success", self.capability == "read_radio" and method == "GET")
                is not True
            ):
                if any(
                    any(
                        text in e.get("error", "")
                        for text in ("Access denied", "Invalid username")
                    )
                    for e in data.get("errors", [])
                ):
                    raise APIError(401)
                raise ValueError("request rejected")
            diagnostic.update(stage="complete", result="ok")
            return data.get("data")
        except TimeoutError:
            diagnostic["result"] = "timeout"
            raise
        finally:
            stage(diagnostic["stage"])

    def login(self, force=False):
        if self.token and not force:
            return
        if not force and self.session.exists():
            saved = json.loads(self.session.read_text())
            if time.time() < saved["until"]:
                self.token = saved["token"]
                return
        data = self.request(
            "POST",
            "/api/login",
            {"username": target("USERNAME"), "password": target("PASSWORD")},
        )
        self.token = data["token"]
        if not isinstance(self.token, str) or not self.token:
            raise ValueError("missing token")
        ttl = int(data.get("expires") or 300)
        if ttl <= 0:
            ttl = 300
        with tempfile.NamedTemporaryFile(
            mode="w", dir=self.session.parent, delete=False
        ) as f:
            json.dump(
                {
                    "token": self.token,
                    "until": time.time() + max(1, ttl - 30 if ttl > 30 else ttl / 2),
                },
                f,
            )
        os.replace(f.name, self.session)

    def read(self, path):
        self.login()
        try:
            return self.request("GET", path)
        except APIError as error:
            if error.status != 401 or target("TOKEN"):
                raise
        self.login(force=True)
        return self.request("GET", path)


def modems(value):
    if isinstance(value, list):
        for item in value:
            yield from modems(item)
    elif isinstance(value, dict):
        if value.get("success", True) is not True:
            yield None
        elif "data" in value:
            yield from modems(value["data"])
        else:
            yield value


def fields(value):
    queue = [value]
    while queue:
        children = []
        layer = []
        for item in queue:
            if isinstance(item, list):
                children.extend(item)
            elif isinstance(item, dict):
                layer.extend((k.lower(), v) for k, v in item.items())
                children.extend(item.values())
        yield layer
        queue = children


def field(data, *aliases):
    for layer in fields(data):
        for alias in aliases:
            for key, value in layer:
                if key == alias and type(value) in (str, int, float):
                    text = str(value).strip()
                    if text and text.upper() != "N/A":
                        return text
    return ""


def signal(data, aliases, unit):
    for layer in fields(data):
        for key, raw in layer:
            if key not in aliases or type(raw) not in (str, float, int):
                continue
            try:
                number = float(str(raw).strip().lower().removesuffix(unit))
            except ValueError:
                continue
            if math.isfinite(number):
                return number
    return None


def radio(data):
    record = {}
    for key, units in (
        ("rssi", "dbm"),
        ("rsrp", "dbm"),
        ("rsrq", "db"),
        ("sinr", "db"),
        ("rscp", "dbm"),
        ("ecio", "db"),
    ):
        names = (key, "ec/io", "ec_io") if key == "ecio" else (key,)
        number = signal(data, names, units)
        if number is not None:
            record[f"{key}_{units}"] = number
    aliases = {
        "operator": ("operator", "oper", "opern"),
        "network_type": ("conntype", "conn_type", "nettype", "network", "mode", "nw"),
        "band": ("band", "lte_band", "nr_band"),
        "cell_id": ("cell_id", "cellid", "cid"),
        "tac": ("tac",),
        "mcc": ("mcc",),
        "mnc": ("mnc",),
    }
    for key, names in aliases.items():
        if value := field(data, *names):
            record[key] = value
    bands = [
        record.get("band", ""),
        *re.split("[,+]", field(data, "ca_bands", "scc_bands")),
    ]
    for layer in fields(data):
        for key, value in layer:
            if key in ("lte_band", "nr_band") and isinstance(value, str):
                bands.append(value)
            if key not in (
                "cell_info",
                "scc",
                "ca",
                "ca_signal",
                "carriers",
            ) or not isinstance(value, list):
                continue
            for cell in value:
                bands.append(field(cell, "band", "lte_band", "nr_band"))
                if key != "cell_info":
                    continue
                for channel, names, pci, low, high in (
                    ("earfcn", ("earfcn",), "lte_pci", 0, 262143),
                    ("nr_arfcn", ("nr-arfcn", "nr_arfcn"), "nr_pci", 1, 3279165),
                ):
                    number = field(cell, *names)
                    if (
                        channel not in record
                        and number.isdecimal()
                        and low <= int(number) <= high
                    ):
                        record[channel] = number
                        record[pci] = field(cell, "pcid", "pci")
    for key, names in (("earfcn", ("earfcn",)), ("nr_arfcn", ("nr-arfcn", "nr_arfcn"))):
        if value := field(data, *names):
            record.setdefault(key, value)
    if not any(record.get(k) for k in ("nr_arfcn", "lte_pci", "nr_pci")):
        record["lte_pci"] = field(data, "pcid", "pci")
    bands = list(
        dict.fromkeys(
            b.strip() for b in bands if b.strip() and b.strip().upper() != "N/A"
        )
    )
    count = field(data, "ca_count", "scc_count", "ca")
    record["ca_bands"] = "+".join(bands)
    if count.isdecimal() and 0 <= int(count) <= 16:
        record["ca_count"] = int(count)
    return record


def unsigned(value, maximum=2**64 - 1):
    if type(value) not in (str, int):
        return None
    text = str(value).strip()
    if re.fullmatch(r"[0-9]{1,20}", text) and int(text) <= maximum:
        return int(text)
    return None


def carrier(row, source, index):
    if not isinstance(row, dict):
        return None
    item = {}
    for key, rat, maximum in (
        ("nr-arfcn", "NR", 3279165),
        ("nr_arfcn", "NR", 3279165),
        ("earfcn", "LTE", 262143),
        ("arfcn", "", 3279165),
    ):
        channel = unsigned(row.get(key), maximum)
        if channel is not None and (rat != "NR" or channel > 0):
            item["channel"] = channel
            if rat:
                item["rat"] = rat
            break
    band = str(row.get("band", "")).strip()
    if re.fullmatch(r"(?i)(?:(?:LTE|NR|5G NR) )?[bn]?[1-9][0-9]{0,2}", band):
        item["band"] = band
    if not item:
        return None
    item["key"] = f"{source}-{index}"
    if type(row.get("primary")) is bool:
        item["role"] = "primary" if row["primary"] else "secondary"
    for key, maximum in (("pci", 1007), ("cell_id", 2**36 - 1), ("tac", 2**24 - 1)):
        value = unsigned(
            row.get({"pci": "pcid", "cell_id": "cellid"}.get(key), row.get(key)),
            maximum,
        )
        if value is not None:
            item[key] = value
    width = re.fullmatch(r"(?i)(\d+(?:\.\d+)?)\s*MHz", str(row.get("bandwidth", "")))
    if width and 0.001 <= float(width[1]) <= 400:
        item["bandwidth_mhz"] = float(width[1])
    for key, unit, low, high in (
        ("rsrp", "dbm", -160, 0),
        ("rsrq", "db", -50, 20),
        ("rssi", "dbm", -160, 0),
        ("sinr", "db", -50, 80),
    ):
        value = signal({key: row.get(key)}, (key,), unit)
        if value is not None and low <= value <= high:
            item[f"{key}_{unit}"] = value
    return item


def diagnostics(data):
    # Each array is independent. A common band or PCI is not a join key.
    result = {}
    cells = []
    for source in ("cell_info", "ca_signal"):
        rows = data.get(source)
        if isinstance(rows, list):
            for index, row in enumerate(rows[:16]):
                if item := carrier(row, source, index):
                    cells.append(item)
    if cells:
        result["carriers"] = cells
    if data.get("data_conn_state") in ("Connected", "Disconnected", "Unknown"):
        result["data_state"] = data["data_conn_state"]
    for key in ("netstate_id", "operator_state_id", "uptime_s", "reconnects"):
        if (value := unsigned(data.get(key), 2**32 - 1)) is not None:
            result[key] = value
    if data.get("conntype") in ("5G (NSA)", "5G (SA)", "LTE", "4G", "5G"):
        result["mode"] = data["conntype"]
    for key in ("ca_active", "endc", "nr_active"):
        if type(data.get(key)) is bool:
            result[key] = data[key]
    mcc, mnc = str(data.get("mcc", "")), str(data.get("mnc", ""))
    if re.fullmatch("[0-9]{3}", mcc) and re.fullmatch("[0-9]{2,3}", mnc):
        result["plmn"] = mcc + mnc
    rx, tx = unsigned(data.get("rxbytes")), unsigned(data.get("txbytes"))
    if rx is not None and tx is not None:
        result["counters"] = {"point": "modem", "rx_bytes": rx, "tx_bytes": tx}
        slot = str(data.get("active_sim", ""))
        if slot in ("1", "2"):
            result["counters"]["profile"] = "link-" + slot
    return result or None


def identifier(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value)
        or value in (".", "..")
    ):
        raise ValueError("invalid identifier")
    return value


def modem_state(data):
    modem = identifier(data["id"])
    slot = str(data.get("active_sim", ""))
    conn = data.get("data_conn_state")
    stage = str(data.get("mobile_stage", 3))
    available = slot in ("1", "2") and all(
        str(data.get(k, 0)).lower() in ("0", "false")
        for k in ("is_busy", "data_off", "offline", "disabled", "blocked")
    )
    safe = available and conn in ("Connected", "Disconnected") and stage in ("3", "19")
    switch_safe = safe or (
        available
        and conn in ("Connected", "Disconnected", "Unknown")
        and stage in ("1", "2", "5", "6", "7")
    )
    result = {
        "id": modem,
        "sim": slot if slot in ("1", "2") else "",
        "safe": safe,
        "switch_safe": switch_safe,
        "connected": conn == "Connected",
        "radio": radio(data),
        "diagnostics": diagnostics(data),
    }
    imei = str(data.get("imei", ""))
    if re.fullmatch(r"[0-9]{15}", imei) and len(set(imei)) > 1:
        result["hardware_id"] = hashlib.sha256(imei.encode("ascii")).hexdigest()
    return result


def execute(router, op, args):
    if op in ("read_radio", "read_modem_state"):
        devices = list(modems(router.read("/api/modems/status")))
        if op == "read_modem_state":
            identifying_fields = {
                "active_sim",
                "data_conn_state",
                "conntype",
                "rssi",
                "rsrp",
            }
            if any(
                row is None
                or ("id" not in row and identifying_fields.intersection(row))
                for row in devices
            ):
                raise ValueError("incomplete modem status")
            devices = [row for row in devices if "id" in row]
            if len(devices) != 1:
                raise ValueError("ambiguous modem")
            return modem_state(devices[0])
        for device in devices:
            reading = radio(device)
            if any(
                k in reading
                for k in (
                    "rssi_dbm",
                    "rsrp_dbm",
                    "rsrq_db",
                    "sinr_db",
                    "rscp_dbm",
                    "ecio_db",
                )
            ):
                return dict(
                    version=1,
                    type="radio_sample",
                    observed_at=datetime.now(timezone.utc).isoformat(),
                    diagnostics=diagnostics(device) if len(devices) == 1 else None,
                    **reading,
                )
        raise ValueError("missing radio readings")
    modem = identifier(args["modem"])
    if op == "read_sim_state":
        rows = router.read("/api/sim_cards/config")
        cards = []
        for row in rows:
            if row.get("modem") != modem:
                continue
            if (
                row.get("esim_profile")
                or row["position"] not in ("1", "2")
                or row["primary"] not in ("0", "1")
            ):
                raise ValueError("ambiguous physical slots")
            cards.append(
                {
                    "id": identifier(row["id"]),
                    "slot": int(row["position"]),
                    "default": row["primary"] == "1",
                }
            )
        return cards
    router.login()
    if op == "restart_connection":
        router.request("POST", f"/api/modems/{modem}/actions/restart_connection")
    elif op == "activate_sim":
        router.request("POST", f"/api/modems/{modem}/actions/switch_sim")
    elif op == "set_default_sim":
        router.request(
            "PUT",
            "/api/sim_cards/config/" + identifier(args["id"]),
            {"data": {"primary": "1"}},
        )
    else:
        raise ValueError("unknown capability")
    return {"accepted": True}


def main(capability):
    router = None
    try:
        request = json.load(sys.stdin)
        if request["version"] != 1 or request["capability"] != capability:
            raise ValueError("unsupported request")
        router = Router(capability)
        result = execute(router, capability, request["arguments"])
        output = {"result": result}
    except APIError as error:
        output = {"error_status": error.status}
    except TimeoutError:
        output = {"error": "timeout"}
    except Exception:
        output = {"error": "request_failed"}
    output["diagnostics"] = router.diagnostics if router else []
    print(json.dumps(output, allow_nan=False))
