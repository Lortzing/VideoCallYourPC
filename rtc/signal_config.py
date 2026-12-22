"""Validate the optional, public signaling URL without doing DNS or network I/O."""
import ipaddress
import os
from pathlib import Path
import plistlib
import re
import sys


def endpoint(value):
    if not value:
        return ""
    match = re.fullmatch(r"https://(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?/v1", value)
    if not match or len(value) > 2048:
        raise ValueError
    host, port = match.groups()
    host = host.lower()
    if host.startswith("["):
        ipaddress.IPv6Address(host[1:-1])
    elif re.fullmatch(r"[0-9.]+", host):
        if str(ipaddress.IPv4Address(host)) != host:
            raise ValueError
    else:
        name = host[:-1] if host.endswith(".") else host
        if len(name) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                 for label in name.split(".")):
            raise ValueError
    number = int(port or 443)
    if not 1 <= number <= 65535:
        raise ValueError
    return "https://" + host + ("" if number == 443 else f":{number}") + "/v1"


def stun_endpoint(value):
    if not value:
        return ""
    match = re.fullmatch(r"stun:([a-z0-9.-]{1,253}):([1-9][0-9]{0,4})", value)
    if not match:
        raise ValueError
    host, port = match.groups()
    labels = host.split(".")
    if (len(labels) < 2 or int(port) > 65535 or not re.fullmatch("[a-z]{2,63}", labels[-1])
            or host == "home.arpa" or host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
            or any(not re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError
    return value


if __name__ == "__main__":
    try:
        url = endpoint(os.environ.get("VC_SIGNAL_ENDPOINT", ""))
    except ValueError:
        sys.exit("Invalid VC_SIGNAL_ENDPOINT (expected an HTTPS /v1 URL)")
    try:
        stun = stun_endpoint(os.environ.get("VC_STUN_ENDPOINT", ""))
        if stun and not url:
            raise ValueError
    except ValueError:
        sys.exit("Invalid VC_STUN_ENDPOINT or missing HTTPS signal URL")
    platform, file = sys.argv[1:]
    if platform == "apple":
        info = {"VCSignalEndpoint": url} if url else {}
        if stun:
            info["VCStunEndpoint"] = stun
        Path(file).write_bytes(plistlib.dumps(info))
    elif platform == "android":
        Path(file).write_text(url, encoding="ascii")
        Path(file).with_name("StunEndpoint.txt").write_text(stun, encoding="ascii")
    else:
        sys.exit("Unknown platform")
