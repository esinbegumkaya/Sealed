"""Async client: authenticates to the relay and manages one E2E session per contact.

Used by the CLI and by the tests (including the Python ↔ browser interoperability test).
"""

from __future__ import annotations

import asyncio
import itertools
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from . import crypto, protocol, session
from .encoding import b64d, b64e


@dataclass
class Contact:
    user: str
    identity: bytes
    online: bool = False
    verified: bool = False


@dataclass
class Event:
    kind: str  # message | sent | presence | warning | error | session
    peer: str | None = None
    text: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


class IdentityChanged(Exception):
    pass


class Client:
    def __init__(self, user: str, identity: crypto.Identity, url: str, *, known: dict[str, bytes] | None = None):
        self.user = protocol.username(user)
        self.identity = identity
        self.url = url
        self.contacts: dict[str, Contact] = {}
        self.known = dict(known or {})  # TOFU pins: user → identity key seen first
        self.sessions: dict[str, session.Session] = {}
        self.pending: dict[str, session.PendingHandshake] = {}
        self.outbox: dict[str, list[str]] = {}
        self.events: asyncio.Queue[Event] = asyncio.Queue()
        self.on_event: Callable[[Event], Awaitable[None] | None] | None = None
        self._ids = itertools.count(1)
        self._http: aiohttp.ClientSession | None = None
        self._ws: aiohttp.ClientWebSocketResponse[bool] | None = None
        self._reader: asyncio.Task[None] | None = None
        self.ready = asyncio.Event()

    # ── connection ──
    async def connect(self) -> None:
        self._http = aiohttp.ClientSession()
        self._ws = await self._http.ws_connect(self.url, heartbeat=25)
        challenge = await self._ws.receive_json(timeout=10)
        if challenge.get("type") != "challenge":
            raise ConnectionError(f"unexpected frame {challenge}")
        nonce = b64d(challenge["nonce"], 32)
        signature = self.identity.sign(crypto.LABEL_AUTH + nonce + self.user.encode())
        await self._ws.send_str(
            protocol.dumps({"type": "hello", "user": self.user, "identity": b64e(self.identity.public), "sig": b64e(signature)})
        )
        welcome = await self._ws.receive_json(timeout=10)
        if welcome.get("type") != "welcome":
            raise ConnectionError(welcome.get("message", "authentication failed"))
        self._reader = asyncio.create_task(self._read())

    async def close(self) -> None:
        if self._reader:
            self._reader.cancel()
        if self._ws and not self._ws.closed:
            await self._ws.close()
        if self._http and not self._http.closed:
            await self._http.close()

    async def _emit(self, event: Event) -> None:
        await self.events.put(event)
        if self.on_event:
            result = self.on_event(event)
            if asyncio.iscoroutine(result):
                await result

    async def _send_frame(self, frame: dict[str, Any]) -> None:
        if self._ws is None:
            raise RuntimeError("not connected")
        await self._ws.send_str(protocol.dumps(frame))

    async def _send_envelope(self, to: str, envelope: dict[str, Any]) -> None:
        await self._send_frame({"type": "send", "to": to, "id": f"m{next(self._ids)}", "envelope": envelope})

    async def _read(self) -> None:
        if self._ws is None:
            raise RuntimeError("not connected")
        async for msg in self._ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                break
            frame = protocol.parse(msg.data)
            kind = frame["type"]
            if kind == "presence":
                await self._presence(frame["users"])
            elif kind == "deliver":
                await self._deliver(frame["from"], frame["envelope"])
            elif kind == "sent":
                await self._emit(Event("sent", data=frame))
            elif kind == "error":
                await self._emit(Event("error", text=frame.get("message"), data=frame))

    async def _presence(self, users: list[dict[str, Any]]) -> None:
        for entry in users:
            name = entry["user"]
            if name == self.user:
                continue
            identity = b64d(entry["identity"], 32)
            pinned = self.known.get(name)
            if pinned is not None and pinned != identity:
                # Trust on first use: a changed key is either a reinstall or a MITM. Refuse silently switching.
                await self._emit(
                    Event("warning", peer=name, text=f"{name}'s identity key changed; verify the safety number before trusting it")
                )
                continue
            self.known.setdefault(name, identity)
            contact = self.contacts.get(name)
            if contact is None:
                self.contacts[name] = Contact(name, identity, entry["online"])
            else:
                contact.online = entry["online"]
        self.ready.set()
        await self._emit(Event("presence", data={"users": [c.user for c in self.contacts.values() if c.online]}))

    def safety_number(self, peer: str) -> str:
        return crypto.safety_number(self.identity.public, self.contacts[peer].identity)

    # ── sessions ──
    async def send(self, peer: str, text: str) -> None:
        if peer not in self.contacts:
            raise KeyError(f"unknown contact '{peer}'")
        current = self.sessions.get(peer)
        if current is None:
            self.outbox.setdefault(peer, []).append(text)
            if peer not in self.pending:
                pending, hs1 = session.initiate(self.identity, self.contacts[peer].identity)
                self.pending[peer] = pending
                await self._send_envelope(peer, hs1)
            return
        await self._send_envelope(peer, current.encrypt(text))

    async def _deliver(self, sender: str, envelope: dict[str, Any]) -> None:
        contact = self.contacts.get(sender)
        if contact is None:
            await self._emit(Event("error", peer=sender, text="message from an unknown or untrusted identity"))
            return
        try:
            kind = envelope.get("kind")
            if kind == "hs1":
                if sender in self.pending and self.user < sender:
                    return  # both sides initiated; the lower username's handshake wins
                self.pending.pop(sender, None)
                new_session, hs2 = session.respond(self.identity, contact.identity, envelope)
                self.sessions[sender] = new_session
                await self._send_envelope(sender, hs2)
                await self._emit(Event("session", peer=sender, data={"sid": new_session.sid, "role": "responder"}))
                await self._flush(sender)
            elif kind == "hs2":
                pending = self.pending.pop(sender, None)
                if pending is None:
                    raise session.SessionError("unexpected", "unexpected handshake response")
                self.sessions[sender] = session.complete(self.identity, pending, envelope)
                await self._emit(Event("session", peer=sender, data={"sid": self.sessions[sender].sid, "role": "initiator"}))
                await self._flush(sender)
            elif kind == "msg":
                current = self.sessions.get(sender)
                if current is None:
                    raise session.SessionError("unknown_session", "no session with this contact")
                text = current.decrypt(envelope)
                await self._emit(Event("message", peer=sender, text=text, data={"n": envelope["n"]}))
        except session.SessionError as exc:
            await self._emit(Event("error", peer=sender, text=str(exc), data={"code": exc.code}))

    async def _flush(self, peer: str) -> None:
        for text in self.outbox.pop(peer, []):
            await self._send_envelope(peer, self.sessions[peer].encrypt(text))
