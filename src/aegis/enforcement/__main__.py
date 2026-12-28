"""Manage AEGIS blocks by hand (needs sudo).

Usage: python -m aegis.enforcement list | unblock IP | remove
"""

import sys
from pathlib import Path

from aegis.enforcement.audit import audit
from aegis.enforcement.nftables import FirewallError, NftFirewall


def main(args: list[str]) -> int:
    firewall = NftFirewall()
    try:
        match args:
            case ["list"]:
                print(firewall.show())
            case ["unblock", ip]:
                if not firewall.unblock(ip):
                    print(f"{ip} was not blocked")
                    return 0
                print(f"unblocked {ip}")
                audit(Path("audit.log"), "manual_unblock", ip=ip)
            case ["remove"]:
                firewall.remove()
                print("AEGIS firewall table removed")
                audit(Path("audit.log"), "removed_table")
            case _:
                print(__doc__)
                return 2
    except (FirewallError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
