"""Terminal client.

    python -m sealed chat --user alice --server ws://127.0.0.1:6001/ws

Commands: /users, /chat <user>, /verify <user>, /help, /quit. Anything else is sent to
the current contact.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from . import crypto, storage
from .client import Client, Event
from .discovery import discover

HELP = "/users  /chat <user>  /verify <user>  /whoami  /help  /quit"


def _print(line: str) -> None:
    sys.stdout.write(f"\r{line}\n> ")
    sys.stdout.flush()


async def _input(prompt: str = "> ") -> str:
    # input() in a thread works on Windows too (no add_reader on the Proactor loop).
    return await asyncio.get_running_loop().run_in_executor(None, input, prompt)


async def chat(user: str, server: str, passphrase: str | None) -> None:
    folder = storage.home(user)
    key_file, pin_file = folder / "identity.json", folder / "contacts.json"
    if key_file.exists():
        identity = storage.load_identity(key_file, passphrase)
    else:
        identity = crypto.Identity.generate()
        storage.save_identity(key_file, identity, passphrase)
        print(f"created a new identity in {key_file}")
    client = Client(user, identity, server, known=storage.load_pins(pin_file))
    current: list[str | None] = [None]

    def on_event(event: Event) -> None:
        if event.kind == "message":
            _print(f"[{event.peer}] {event.text}")
        elif event.kind == "session":
            _print(f"· encrypted session with {event.peer} ({event.data['sid']})")
        elif event.kind in ("warning", "error"):
            _print(f"! {event.peer + ': ' if event.peer else ''}{event.text}")

    client.on_event = on_event
    await client.connect()
    await client.ready.wait()
    storage.save_pins(pin_file, client.known)
    print(f"signed in as {user} · fingerprint {crypto.short_fingerprint(identity.public)}")
    print(HELP)
    try:
        while True:
            line = (await _input()).strip()
            if not line:
                continue
            if line in ("/quit", "/exit"):
                break
            if line == "/help":
                print(HELP)
            elif line == "/whoami":
                print(f"{user} · {crypto.short_fingerprint(identity.public)}")
            elif line == "/users":
                for c in sorted(client.contacts.values(), key=lambda c: c.user):
                    print(f"  {'●' if c.online else '○'} {c.user:20} {crypto.short_fingerprint(c.identity)}")
            elif line.startswith("/chat "):
                peer = line.split(maxsplit=1)[1]
                if peer not in client.contacts:
                    print(f"! no contact named {peer}")
                else:
                    current[0] = peer
                    print(f"chatting with {peer}")
            elif line.startswith("/verify "):
                peer = line.split(maxsplit=1)[1]
                if peer in client.contacts:
                    print(f"safety number with {peer}:\n  {client.safety_number(peer)}\ncompare it with {peer} in person or on a call.")
            elif current[0] is None:
                print("! pick a contact first: /chat <user>")
            else:
                await client.send(current[0], line)
            storage.save_pins(pin_file, client.known)
    finally:
        await client.close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sealed chat", description="End-to-end encrypted terminal chat.")
    parser.add_argument("--user", required=True)
    parser.add_argument("--server", help="relay URL, e.g. ws://192.168.1.20:6001/ws (default: discover on the LAN)")
    parser.add_argument("--passphrase", action="store_true", help="protect the identity key with a passphrase")
    args = parser.parse_args(argv)
    server = args.server
    if not server:
        print("looking for a relay on the LAN (UDP 6000)…")
        beacons = discover(3.0)
        if not beacons:
            sys.exit("no relay found; start one with `python -m sealed relay --host 0.0.0.0 --announce` or pass --server")
        server = beacons[0].url
        print(f"found relay {beacons[0].server} at {server}")
    passphrase = getpass.getpass("passphrase: ") if args.passphrase else None
    try:
        asyncio.run(chat(args.user, server, passphrase))
    except KeyboardInterrupt:
        pass
