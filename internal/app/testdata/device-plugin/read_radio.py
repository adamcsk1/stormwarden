"""Fixture for a router exposing signal strength in tenths of a dBm."""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

assert json.load(sys.stdin)["capability"] == "read_radio"
assert "APP_PASSWORD" not in os.environ
device = json.loads(Path(os.environ["STORMWARDEN_PLUGIN_TARGET_URL"]).read_text())
print(
    json.dumps(
        {
            "version": 1,
            "type": "radio_sample",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "rsrp_dbm": device["cell"]["signal_tenths"] / 10,
        }
    )
)
