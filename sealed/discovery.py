"""LAN discovery over UDP broadcast (port 6000).

Only the *relay* is announced: presence and identities come from the authenticated relay, so
a spoofed beacon can at worst point a client at a relay that cannot read its messages.
"""

from __future__ import annotations

import asyncio
import json
import socket
import time
from dataclasses import dataclass

DISCOVERY_PORT = 6000
INTERVAL = 2.0


@dataclass(frozen=True)
class Beacon:
    host: str
    port: int
    server: str

    @property
    def url(self) -> str:
        return f"ws://{self.host}:{self.port}/ws"


def beacon_payload(port: int, server_id: str) -> bytes:
    return json.dumps({"service": "sealed", "v": 1, "port": port, "server": server_id}).encode()


def parse_beacon(data: bytes, host: str) -> Beacon | None:
    try:
        obj = json.loads(data[:512])
        if obj.get("service") != "sealed" or obj.get("v") != 1:
            return None
        port, server = obj["port"], obj["server"]
        if not isinstance(port, int) or not 0 < port < 65536 or not isinstance(server, str) or len(server) > 32:
            return None
        return Beacon(host, port, server)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


async def announce_forever(port: int, server_id: str, *, target: str = "255.255.255.255", dport: int = DISCOVERY_PORT) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setblocking(False)
    payload = beacon_payload(port, server_id)
    try:
        while True:
            try:
                sock.sendto(payload, (target, dport))
            except OSError:
                pass  # no route to the broadcast address (e.g. offline); try again later
            await asyncio.sleep(INTERVAL)
    finally:
        sock.close()


def discover(timeout: float = 3.0, *, port: int = DISCOVERY_PORT) -> list[Beacon]:
    """Listens for relay beacons for `timeout` seconds."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", port))
    sock.settimeout(0.2)
    found: dict[tuple[str, int], Beacon] = {}
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                data, (host, _sport) = sock.recvfrom(1024)
            except TimeoutError:
                continue
            beacon = parse_beacon(data, host)
            if beacon:
                found[(beacon.host, beacon.port)] = beacon
    finally:
        sock.close()
    return list(found.values())
