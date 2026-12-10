"""The relay: an untrusted message router.

Clients prove ownership of their identity key with a signed challenge, then exchange
end-to-end encrypted envelopes through the relay. The relay sees who talks to whom and
when (metadata), never message contents or session keys. It also serves the web client.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aiohttp import WSMsgType, web

from . import crypto, protocol
from .encoding import b64d, b64e

log = logging.getLogger("sealed.relay")
WEB_ROOT = Path(__file__).resolve().parent.parent / "web"

AUTH_TIMEOUT = 10.0
QUEUE_LIMIT = 50
QUEUE_TTL = 3600.0
MAX_CONNECTIONS = 500


@dataclass
class TokenBucket:
    """Per-connection rate limit: `rate` frames per second, bursts up to `capacity`."""

    rate: float = 10.0
    capacity: float = 30.0
    tokens: float = 30.0
    stamp: float = field(default_factory=time.monotonic)

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


@dataclass
class Account:
    identity: str
    last_seen: float = 0.0
    queue: deque[tuple[float, dict[str, Any]]] = field(default_factory=deque)


class Relay:
    def __init__(self, *, state_file: Path | None = None, allowed_origins: set[str] | None = None, show_traffic: bool = False):
        self.accounts: dict[str, Account] = {}
        self.online: dict[str, web.WebSocketResponse] = {}
        self.state_file = state_file
        self.allowed_origins = allowed_origins
        self.show_traffic = show_traffic
        self.server_id = b64e(os.urandom(9))
        self._tasks: set[asyncio.Task[None]] = set()
        self.stats = {"connections": 0, "auth_failures": 0, "delivered": 0, "queued": 0, "rejected": 0}
        self._load()

    # ── persistence of the username → identity registry ──
    def _load(self) -> None:
        if self.state_file and self.state_file.exists():
            data = json.loads(self.state_file.read_text("utf-8"))
            for user, identity in data.get("accounts", {}).items():
                self.accounts[protocol.username(user)] = Account(identity=identity)

    def _save(self) -> None:
        if self.state_file:
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps({"accounts": {u: a.identity for u, a in self.accounts.items()}}, indent=2), "utf-8")
            tmp.replace(self.state_file)

    # ── HTTP app ──
    def app(self) -> web.Application:
        app = web.Application(middlewares=[security_headers], client_max_size=64 * 1024)
        app.router.add_get("/ws", self.websocket)
        app.router.add_get("/healthz", self.health)
        if WEB_ROOT.exists():
            app.router.add_get("/", self.page("app.html"))
            app.router.add_get("/lab", self.page("index.html"))
            app.router.add_static("/", WEB_ROOT, show_index=False, follow_symlinks=False)
        return app

    @staticmethod
    def page(name: str) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
        async def handler(_request: web.Request) -> web.StreamResponse:
            return web.FileResponse(WEB_ROOT / name)

        return handler

    async def health(self, _request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "server": self.server_id, "online": len(self.online), **self.stats})

    # ── presence ──
    def presence(self) -> dict[str, Any]:
        users = [
            {"user": u, "identity": a.identity, "online": u in self.online, "last_seen": round(a.last_seen)}
            for u, a in sorted(self.accounts.items())
        ]
        return {"type": "presence", "users": users}

    async def broadcast_presence(self) -> None:
        frame = protocol.dumps(self.presence())
        await asyncio.gather(*(ws.send_str(frame) for ws in list(self.online.values()) if not ws.closed), return_exceptions=True)

    # ── websocket handler ──
    async def websocket(self, request: web.Request) -> web.WebSocketResponse:
        if not self.origin_allowed(request):
            raise web.HTTPForbidden(text="origin not allowed")
        if len(self.online) >= MAX_CONNECTIONS:
            raise web.HTTPServiceUnavailable(text="relay is full")
        ws = web.WebSocketResponse(heartbeat=25, max_msg_size=protocol.MAX_FRAME_BYTES)
        await ws.prepare(request)
        self.stats["connections"] += 1
        user: str | None = None
        try:
            user = await self.authenticate(ws)
            if user is None:
                return ws
            await self.serve(ws, user)
        finally:
            if user and self.online.get(user) is ws:
                del self.online[user]
                self.accounts[user].last_seen = time.time()
                log.info("%s disconnected", user)
                # The handler may be cancelled when the peer goes away; announce from a separate task.
                task = asyncio.create_task(self.broadcast_presence())
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        return ws

    def origin_allowed(self, request: web.Request) -> bool:
        """Browsers send Origin; accept the relay's own origin or an explicit allow-list.
        Non-browser clients (CLI, tests) send no Origin header."""
        origin = request.headers.get("Origin")
        if origin is None:
            return True
        if self.allowed_origins is not None:
            return origin in self.allowed_origins
        return urlsplit(origin).netloc == request.host

    async def error(self, ws: web.WebSocketResponse, code: str, message: str) -> None:
        if not ws.closed:
            await ws.send_str(protocol.dumps({"type": "error", "code": code, "message": message}))

    async def authenticate(self, ws: web.WebSocketResponse) -> str | None:
        nonce = os.urandom(32)
        await ws.send_str(protocol.dumps({"type": "challenge", "nonce": b64e(nonce), "server": self.server_id}))
        try:
            msg = await ws.receive(timeout=AUTH_TIMEOUT)
        except asyncio.TimeoutError:
            await self.error(ws, "timeout", "no hello within 10 s")
            await ws.close()
            return None
        if msg.type != WSMsgType.TEXT:
            await ws.close()
            return None
        try:
            frame = protocol.client_frame(protocol.parse(msg.data))
            if frame["type"] != "hello":
                raise protocol.ProtocolError("auth_required", "authenticate first")
            user: str = frame["user"]
            identity: str = frame["identity"]
            crypto.verify(b64d(identity, 32), b64d(frame["sig"], 64), crypto.LABEL_AUTH + nonce + user.encode())
        except (protocol.ProtocolError, crypto.CryptoError, ValueError) as exc:
            self.stats["auth_failures"] += 1
            code = exc.code if isinstance(exc, protocol.ProtocolError) else "auth_failed"
            await self.error(ws, code, str(exc) if isinstance(exc, protocol.ProtocolError) else "challenge signature is invalid")
            await ws.close()
            return None

        account = self.accounts.get(user)
        if account and account.identity != identity:
            self.stats["auth_failures"] += 1
            await self.error(ws, "identity_mismatch", f"'{user}' is registered to a different identity key")
            await ws.close()
            return None
        if account is None:
            account = self.accounts[user] = Account(identity=identity)
            self._save()
        previous = self.online.get(user)
        if previous is not None and not previous.closed:
            await self.error(previous, "replaced", "signed in from another connection")
            await previous.close()
        self.online[user] = ws
        account.last_seen = time.time()
        await ws.send_str(protocol.dumps({"type": "welcome", "user": user, "server": self.server_id}))
        log.info("%s authenticated (%s)", user, crypto.short_fingerprint(b64d(identity, 32)))
        await self.broadcast_presence()
        await self.flush_queue(user, ws)
        return user

    async def flush_queue(self, user: str, ws: web.WebSocketResponse) -> None:
        queue = self.accounts[user].queue
        now = time.time()
        while queue:
            stamp, frame = queue.popleft()
            if now - stamp <= QUEUE_TTL:
                await ws.send_str(protocol.dumps(frame))
                self.stats["delivered"] += 1

    async def serve(self, ws: web.WebSocketResponse, user: str) -> None:
        bucket = TokenBucket()
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                break
            if not bucket.take():
                self.stats["rejected"] += 1
                await self.error(ws, "rate_limited", "slow down")
                continue
            try:
                frame = protocol.client_frame(protocol.parse(msg.data))
            except protocol.ProtocolError as exc:
                self.stats["rejected"] += 1
                await self.error(ws, exc.code, str(exc))
                continue
            if frame["type"] == "ping":
                await ws.send_str('{"type":"pong"}')
            elif frame["type"] == "send":
                await self.route(ws, user, frame)
            else:
                await self.error(ws, "bad_frame", "already authenticated")

    async def route(self, ws: web.WebSocketResponse, sender: str, frame: dict[str, Any]) -> None:
        to = frame["to"]
        if to not in self.accounts:
            await self.error(ws, "unknown_user", f"no user named '{to}'")
            return
        if to == sender:
            await self.error(ws, "bad_frame", "cannot send to yourself")
            return
        envelope = frame["envelope"]
        deliver = {"type": "deliver", "from": sender, "envelope": envelope}
        if self.show_traffic:
            # The relay's whole view of a message: metadata and opaque ciphertext.
            log.info("relay %s → %s %s %s", sender, to, envelope["kind"], json.dumps(envelope)[:120])
        target = self.online.get(to)
        queued = target is None or target.closed
        if target is not None and not target.closed:
            await target.send_str(protocol.dumps(deliver))
            self.stats["delivered"] += 1
        else:
            queue = self.accounts[to].queue
            if len(queue) >= QUEUE_LIMIT:
                await self.error(ws, "queue_full", f"{to}'s offline queue is full")
                return
            queue.append((time.time(), deliver))
            self.stats["queued"] += 1
        await ws.send_str(protocol.dumps({"type": "sent", "id": frame["id"], "queued": queued}))


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


@web.middleware
async def security_headers(request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]) -> web.StreamResponse:
    response = await handler(request)
    if not isinstance(response, web.WebSocketResponse):
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


async def run(host: str, port: int, *, state_file: Path | None, announce: bool, show_traffic: bool, origins: set[str] | None) -> None:
    relay = Relay(state_file=state_file, allowed_origins=origins, show_traffic=show_traffic)
    runner = web.AppRunner(relay.app(), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    log.info("relay %s listening on http://%s:%d  (web client at /, security lab at /lab)", relay.server_id, host, port)
    tasks = []
    if announce:
        from .discovery import announce_forever

        tasks.append(asyncio.create_task(announce_forever(port, relay.server_id)))
    try:
        await asyncio.Event().wait()
    finally:
        for t in tasks:
            t.cancel()
        await runner.cleanup()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sealed relay", description="Run the Sealed relay and web client.")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (use 0.0.0.0 for the LAN)")
    parser.add_argument("--port", type=int, default=6001)
    parser.add_argument("--state", type=Path, help="JSON file that keeps the username → identity registry")
    parser.add_argument("--announce", action="store_true", help="broadcast the relay on the LAN (UDP 6000)")
    parser.add_argument("--show-traffic", action="store_true", help="log what the relay sees of each message")
    parser.add_argument("--origin", action="append", help="allowed WebSocket Origin (repeatable)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    try:
        asyncio.run(
            run(
                args.host,
                args.port,
                state_file=args.state,
                announce=args.announce,
                show_traffic=args.show_traffic,
                origins=set(args.origin) if args.origin else None,
            )
        )
    except KeyboardInterrupt:
        pass
