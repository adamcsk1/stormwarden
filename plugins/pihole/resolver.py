"""Read Pi-hole v6 evidence in one temporary session per invocation."""

import http.client
import json
import math
import os
import re
import sys
import time
from urllib.parse import urlencode, urlsplit


class API:
    def __init__(self):
        self.url = urlsplit(os.environ["STORMWARDEN_PLUGIN_TARGET_URL"])
        self.sid = ""

    def request(self, method, path, body=None, limit=1 << 20):
        # A single direct connection: no redirects, proxies, or credential replay.
        if self.url.scheme == "https":
            connection = http.client.HTTPSConnection
        elif (
            self.url.scheme == "http"
            and os.getenv("STORMWARDEN_PLUGIN_TARGET_ALLOW_INSECURE_HTTP") == "true"
        ):
            connection = http.client.HTTPConnection
        else:
            raise ValueError("invalid transport")
        conn = connection(self.url.hostname, self.url.port, timeout=2)
        try:
            headers = {"Content-Type": "application/json"}
            if self.sid:
                headers["X-FTL-SID"] = self.sid
            conn.request(method, self.url.path.rstrip("/") + path, body, headers)
            response = conn.getresponse()
            return response.status, response.read(limit + 1)
        finally:
            conn.close()

    def read(self, path):
        status, raw = self.request("GET", path)
        if not 200 <= status < 300:
            raise APIError(status)
        if len(raw) > 1 << 20:
            raise ValueError("response too large")
        return json.loads(raw)


class APIError(Exception):
    def __init__(self, status):
        self.status = status


def query_text(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("invalid query text")
    return value[:200]


def correlate(api, args, result):
    probe = args["probe_ms"] / 1000
    name = args["query"]
    result["query"] = "unavailable"
    try:
        if not name:
            raise ValueError("missing query")
        params = urlencode(
            {
                "domain": name,
                "from": f"{probe - 5:.3f}",
                "until": f"{time.time() + 5:.3f}",
                "length": 5,
            }
        )
        rows = api.read("/queries?" + params)["queries"]
        if not isinstance(rows, list):
            raise ValueError("invalid query list")
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("domain"), str):
                raise ValueError("invalid query row")
            if row["domain"] == name:
                reply = row.get("reply")
                if reply is None:
                    reply = {}
                if not isinstance(reply, dict):
                    raise ValueError("invalid query reply")
                seconds = reply.get("time")
                if seconds is not None:
                    if type(seconds) not in (int, float) or seconds < 0:
                        raise ValueError("invalid reply time")
                    milliseconds = seconds * 1000.0
                    if not math.isfinite(milliseconds):
                        raise ValueError("invalid reply time")
                    result["reply_time"] = milliseconds
                result.update(
                    query="observed",
                    status=query_text(row.get("status")),
                    upstream=query_text(row.get("upstream")),
                    reply=query_text(reply.get("type")),
                )
                break
        else:
            result["query"] = "not_observed"
    except APIError as err:
        result.update(failure="queries", http_status=err.status)
    except (
        OSError,
        http.client.HTTPException,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
    ):
        result["failure"] = "queries"
    types = []
    for msg in api.read("/info/messages")["messages"]:
        kind = msg["type"][:200]
        if probe - 300 <= msg["timestamp"] <= time.time() + 60 and kind not in types:
            types.append(kind)
            if len(types) == 3:
                break
    result["types"] = types


def run(capability):
    envelope = json.load(sys.stdin)
    if envelope["version"] != 1 or envelope["capability"] != capability:
        raise ValueError("invalid invocation")
    api = API()
    result = {"cleanup_uncertain": True}
    stage = "authenticate"
    try:
        payload = json.dumps(
            {"password": os.environ["STORMWARDEN_PLUGIN_TARGET_PASSWORD"]}
        )
        status, raw = api.request("POST", "/auth", payload, 65536)
        # Recover an issued SID even if the rest of the response was truncated.
        match = re.search(rb'"sid"\s*:\s*("(?:\\.|[^"\\])*")', raw)
        if match:
            api.sid = json.loads(match[1])
        if not 200 <= status < 300:
            result["cleanup_uncertain"] = False
            raise APIError(status)
        if len(raw) > 65536:
            raise ValueError("response too large")
        session = json.loads(raw)["session"]
        api.sid = session.get("sid") or ""
        result["cleanup_uncertain"] = False
        if session["valid"] is not True:
            raise ValueError("invalid session")
        if capability == "check_dns_health":
            stage = "health"
            ftl = api.read("/info/ftl")["ftl"]
            result.update(pid=ftl["pid"], uptime_ms=ftl.get("uptime"))
        else:
            stage = "messages"
            correlate(api, envelope["arguments"], result)
    except APIError as err:
        result.update(failure=stage, http_status=err.status)
    except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError):
        result["failure"] = stage
        result.pop("http_status", None)
    finally:
        if api.sid:
            result["cleanup_uncertain"] = True
            logout_status = None
            try:
                logout_status, _ = api.request("DELETE", "/auth", limit=4096)
                result["cleanup_uncertain"] = not (
                    200 <= logout_status < 300 or logout_status == 404
                )
            except (OSError, http.client.HTTPException, ValueError):
                pass
            if result["cleanup_uncertain"]:
                result["failure"] = "logout"
                if logout_status is None:
                    result.pop("http_status", None)
                else:
                    result["http_status"] = logout_status
    print(json.dumps({"result": result}, allow_nan=False))
