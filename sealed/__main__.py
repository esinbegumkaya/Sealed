"""python -m sealed {relay|chat|discover|crack-prototype}"""

from __future__ import annotations

import sys


def main() -> None:
    commands = {"relay", "chat", "discover", "crack-prototype"}
    if len(sys.argv) < 2 or sys.argv[1] not in commands:
        sys.exit(
            "usage: python -m sealed {relay|chat|discover|crack-prototype} [options]\n"
            "  relay     run the relay and the web client (http://127.0.0.1:6001)\n"
            "  chat      terminal client\n"
            "  discover  list relays announced on the LAN\n"
            "  crack-prototype  break the homemade key exchange of the first prototype"
        )
    command, argv = sys.argv[1], sys.argv[2:]
    if command == "relay":
        from .relay import main as run

        run(argv)
    elif command == "chat":
        from .cli import main as run

        run(argv)
    elif command == "discover":
        from .discovery import discover

        found = discover(3.0)
        for beacon in found:
            print(f"{beacon.server}  {beacon.url}")
        if not found:
            print("no relays answered within 3 s")
    else:
        from .prototype_attack import main as run

        run(argv)


if __name__ == "__main__":
    main()
