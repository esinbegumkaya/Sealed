"""The relay end to end: authentication, routing, queueing, limits, and what it can see."""

import asyncio
import json
import logging

import aiohttp
import pytest
from aiohttp.test_utils import TestServer

from sealed import crypto, protocol
from sealed.client import Client
from sealed.encoding import b64e
from sealed.relay import Relay


@pytest.fixture
async def aiohttp_server_factory():
    servers = []

    async def make(**kwargs):
        r = Relay(**kwargs)
        server = TestServer(r.app())
        await server.start_server()
        server.relay = r
        server.ws_url = str(server.make_url("/ws"))
        servers.append(server)
        return server

    yield make
    for c in CLIENTS:
        await c.close()
    CLIENTS.clear()
    for s in servers:
        await s.close()


@pytest.fixture
async def relay(aiohttp_server_factory):
    return await aiohttp_server_factory()


CLIENTS = []


async def connect(server, user, identity=None, **kw):
    client = Client(user, identity or crypto.Identity.generate(), server.ws_url, **kw)
    CLIENTS.append(client)
    await client.connect()
    await asyncio.wait_for(client.ready.wait(), 5)
    return client


async def next_event(client, kind, timeout=5):
    while True:
        event = await asyncio.wait_for(client.events.get(), timeout)
        if event.kind == kind:
            return event


async def test_two_clients_exchange_messages(relay):
    alice = await connect(relay, "alice")
    bob = await connect(relay, "bob")
    await asyncio.wait_for(_until(lambda: "bob" in alice.contacts and "alice" in bob.contacts), 5)
    await alice.send("bob", "Merhaba Bob 🔐")
    event = await next_event(bob, "message")
    assert (event.peer, event.text) == ("alice", "Merhaba Bob 🔐")
    await bob.send("alice", "hi alice")
    assert (await next_event(alice, "message")).text == "hi alice"
    assert alice.safety_number("bob") == bob.safety_number("alice")
    await alice.close()
    await bob.close()


async def test_relay_never_sees_plaintext(relay, caplog):
    relay.relay.show_traffic = True
    caplog.set_level(logging.INFO, logger="sealed.relay")
    alice, bob = await connect(relay, "alice"), await connect(relay, "bob")
    await asyncio.wait_for(_until(lambda: "bob" in alice.contacts), 5)
    secret = "the vault code is 4512"
    await alice.send("bob", secret)
    await next_event(bob, "message")
    assert "relay alice → bob msg" in caplog.text
    assert secret not in caplog.text and "4512" not in caplog.text
    await alice.close()
    await bob.close()


async def test_offline_messages_are_queued_and_delivered(relay):
    alice = await connect(relay, "alice")
    bob_id = crypto.Identity.generate()
    bob = await connect(relay, "bob", bob_id)
    await asyncio.wait_for(_until(lambda: "bob" in alice.contacts and "alice" in bob.contacts), 5)
    await alice.send("bob", "first")
    await next_event(bob, "message")
    await bob.close()
    await asyncio.wait_for(_until(lambda: not alice.contacts["bob"].online), 5)
    while not alice.events.empty():
        alice.events.get_nowait()
    await alice.send("bob", "while you were away")
    sent = await next_event(alice, "sent")
    assert sent.data["queued"] is True
    # Bob comes back with the same identity but a fresh process: he needs a new session,
    # so this queued message can't be read — and that is reported, not silently dropped.
    bob2 = await connect(relay, "bob", bob_id)
    event = await next_event(bob2, "error")
    assert event.data["code"] == "unknown_session"
    await alice.close()
    await bob2.close()


async def test_username_cannot_be_taken_over_with_another_key(relay):
    first = await connect(relay, "alice")
    with pytest.raises(ConnectionError, match="different identity key"):
        await connect(relay, "alice")
    await first.close()


async def test_bad_challenge_signature_is_rejected(relay):
    async with aiohttp.ClientSession() as http, http.ws_connect(relay.ws_url) as ws:
        challenge = await ws.receive_json()
        assert challenge["type"] == "challenge"
        me = crypto.Identity.generate()
        bad = me.sign(b"not the nonce")
        await ws.send_str(json.dumps({"type": "hello", "user": "mallory", "identity": b64e(me.public), "sig": b64e(bad)}))
        reply = await ws.receive_json()
        assert reply == {"type": "error", "code": "auth_failed", "message": "challenge signature is invalid"}
    assert relay.relay.stats["auth_failures"] == 1


async def test_send_before_auth_is_rejected(relay):
    async with aiohttp.ClientSession() as http, http.ws_connect(relay.ws_url) as ws:
        await ws.receive_json()
        await ws.send_str(json.dumps({"type": "ping"}))
        reply = await ws.receive_json()
        assert reply["code"] == "auth_required"


@pytest.mark.parametrize(
    "frame",
    [
        "not json",
        '{"type":"send","to":"bob","id":"1","envelope":{"kind":"msg","sid":"x","n":0,"iv":"x","ct":"x"}}',
        '{"type":"send","to":"BOB!","id":"1","envelope":{}}',
        '{"type":"send","to":"bob","id":"1","envelope":{"kind":"hs1","eph":"' + "A" * 43 + '","sig":"' + "A" * 86 + '","extra":1}}',
        '{"type":"nope"}',
    ],
)
async def test_malformed_frames_get_errors_not_crashes(relay, frame):
    alice = await connect(relay, "alice")
    await connect(relay, "bob")
    await alice._ws.send_str(frame)
    event = await next_event(alice, "error")
    assert event.data["code"] in ("bad_frame", "bad_username")
    await alice.send("bob", "still works")  # connection survives


async def test_rate_limit(relay):
    alice = await connect(relay, "alice")
    for _ in range(60):
        await alice._ws.send_str('{"type":"ping"}')
    event = await next_event(alice, "error")
    assert event.data["code"] == "rate_limited"


async def test_identity_change_is_flagged_by_tofu(relay):
    alice = await connect(relay, "alice", known={"bob": crypto.Identity.generate().public})
    await connect(relay, "bob")
    warning = await next_event(alice, "warning")
    assert warning.peer == "bob" and "identity key changed" in warning.text
    assert "bob" not in alice.contacts


async def test_foreign_origin_is_refused(relay):
    async with aiohttp.ClientSession() as http:
        with pytest.raises(aiohttp.WSServerHandshakeError):
            await http.ws_connect(relay.ws_url, headers={"Origin": "https://evil.example"})


async def test_security_headers_and_health(relay):
    async with aiohttp.ClientSession() as http:
        async with http.get(relay.make_url("/healthz")) as r:
            assert (await r.json())["ok"] is True
            assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
            assert r.headers["X-Content-Type-Options"] == "nosniff"


async def test_registry_persists(tmp_path, aiohttp_server_factory):
    state = tmp_path / "relay.json"
    server = await aiohttp_server_factory(state_file=state)
    me = crypto.Identity.generate()
    c = await connect(server, "carol", me)
    await c.close()
    assert json.loads(state.read_text())["accounts"]["carol"] == b64e(me.public)
    assert Relay(state_file=state).accounts["carol"].identity == b64e(me.public)


async def _until(predicate):
    while not predicate():
        await asyncio.sleep(0.01)


def test_protocol_rejects_oversized_frames():
    with pytest.raises(protocol.ProtocolError) as err:
        protocol.parse("x" * (protocol.MAX_FRAME_BYTES + 1))
    assert err.value.code == "too_large"
