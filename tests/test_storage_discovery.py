import asyncio
import socket

import pytest

from sealed import crypto, discovery, storage


def test_identity_round_trip_plain_and_with_passphrase(tmp_path):
    me = crypto.Identity.generate()
    storage.save_identity(tmp_path / "plain.json", me)
    assert storage.load_identity(tmp_path / "plain.json").public == me.public
    storage.save_identity(tmp_path / "locked.json", me, "correct horse")
    assert storage.load_identity(tmp_path / "locked.json", "correct horse").public == me.public
    assert "seed" in (tmp_path / "locked.json").read_text() and me.seed().hex() not in (tmp_path / "locked.json").read_text()
    with pytest.raises(ValueError, match="wrong passphrase"):
        storage.load_identity(tmp_path / "locked.json", "wrong")
    with pytest.raises(ValueError, match="passphrase"):
        storage.load_identity(tmp_path / "locked.json")


def test_pins_round_trip(tmp_path):
    pins = {"bob": crypto.Identity.generate().public}
    storage.save_pins(tmp_path / "c.json", pins)
    assert storage.load_pins(tmp_path / "c.json") == pins


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def test_beacon_is_discovered_over_udp():
    port = free_udp_port()
    task = asyncio.create_task(discovery.announce_forever(6001, "relay123", target="127.0.0.1", dport=port))
    try:
        found = await asyncio.get_running_loop().run_in_executor(None, lambda: discovery.discover(2.5, port=port))
    finally:
        task.cancel()
    assert discovery.Beacon("127.0.0.1", 6001, "relay123") in found
    assert found[0].url == "ws://127.0.0.1:6001/ws"


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"{}",
        b"not json",
        b'{"service":"sealed","v":2,"port":99999,"server":"x"}',
        b'{"service":"other","v":2,"port":1,"server":"x"}',
        b"[1,2]",
    ],
)
def test_hostile_beacons_are_ignored(payload):
    assert discovery.parse_beacon(payload, "10.0.0.1") is None
