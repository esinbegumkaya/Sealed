"""A Python Sealed client used by the browser interop test.

Signs in as `alice`, waits for `bob`, sends one message and prints every event as a JSON line.
"""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from sealed import crypto
from sealed.client import Client


async def main(url: str) -> None:
    client = Client("alice", crypto.Identity.generate(), url)
    await client.connect()
    print(json.dumps({"event": "ready"}), flush=True)
    while "bob" not in client.contacts or not client.contacts["bob"].online:
        await asyncio.sleep(0.05)
    await client.send("bob", "Merhaba from Python 🐍")
    deadline = asyncio.get_running_loop().time() + 20
    while asyncio.get_running_loop().time() < deadline:
        event = await asyncio.wait_for(client.events.get(), 20)
        print(json.dumps({"event": event.kind, "peer": event.peer, "text": event.text}), flush=True)
        if event.kind == "message":
            print(json.dumps({"event": "safety", "number": client.safety_number("bob")}), flush=True)
            await client.send("bob", f"echo: {event.text}")
            await asyncio.sleep(0.5)
            break
    await client.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
