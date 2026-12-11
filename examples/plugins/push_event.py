"""Send one event. Reuse its ID and timestamp when retrying after a network error."""

import argparse
import http.client
import json
import os
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("url", "id", "observed_at", "event", "message"):
        parser.add_argument(argument)
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
    ):
        parser.error("provide the HTTPS plugin-records endpoint")
    record = dict(
        version=1,
        type="device_event",
        id=args.id,
        observed_at=args.observed_at,
        event=args.event,
        message=args.message,
    )
    connection = http.client.HTTPSConnection(url.hostname, url.port, timeout=5)
    try:
        connection.request(
            "POST",
            url.path,
            json.dumps(record),
            {
                "Authorization": "Bearer " + os.environ["STORMWARDEN_PUSH_TOKEN"],
                "Content-Type": "application/json",
            },
        )
        status = connection.getresponse().status
        if status != 204:
            raise SystemExit(f"Stormwarden returned HTTP {status}")
    finally:
        connection.close()


if __name__ == "__main__":
    main()
