"""Temporary IP blocks in a dedicated nftables table.

AEGIS only ever touches the table `inet aegis`. It never flushes the ruleset.
Every block carries a timeout, so the kernel removes it even if AEGIS stops.
"""

import subprocess
from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address, ip_address

TABLE = "inet aegis"
MAX_SECONDS = 604_800

# Safe to repeat. Only AEGIS's own chain is emptied and refilled.
SETUP = f"""\
add table {TABLE}
add set {TABLE} blocked4 {{ type ipv4_addr; flags timeout; }}
add set {TABLE} blocked6 {{ type ipv6_addr; flags timeout; }}
add chain {TABLE} input {{ type filter hook input priority -10; policy accept; }}
flush chain {TABLE} input
add rule {TABLE} input ip saddr @blocked4 drop
add rule {TABLE} input ip6 saddr @blocked6 drop
"""

Runner = Callable[[list[str], str | None], subprocess.CompletedProcess[str]]


class FirewallError(Exception):
    """The firewall could not be read or changed."""


def _run(args: list[str], text: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, input=text, capture_output=True, text=True, timeout=10, check=False
    )


def _parse(ip: str) -> IPv4Address | IPv6Address:
    """Return a clean address, so no other text can reach nft."""
    if "%" in ip:
        raise ValueError("address must not contain '%'")
    address = ip_address(ip)
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _element(ip: str) -> tuple[str, str]:
    address = _parse(ip)
    return f"blocked{address.version}", str(address)


class NftFirewall:
    """Add, check and remove blocks. Needs the CAP_NET_ADMIN permission."""

    def __init__(self, runner: Runner = _run) -> None:
        self._runner = runner

    def _nft(
        self, args: list[str], text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        try:
            return self._runner(["nft", *args], text)
        except (OSError, subprocess.SubprocessError) as error:
            raise FirewallError(f"cannot run nft: {error}") from error

    def _must(self, args: list[str], text: str | None = None) -> str:
        result = self._nft(args, text)
        if result.returncode != 0:
            raise FirewallError(result.stderr.strip() or "nft failed")
        return result.stdout

    def setup(self) -> None:
        """Create the AEGIS table. Existing blocks are kept."""
        self._must(["-f", "-"], SETUP)

    def is_blocked(self, ip: str) -> bool:
        name, address = _element(ip)
        result = self._nft(["get", "element", "inet", "aegis", name, f"{{{address}}}"])
        return result.returncode == 0

    def block(self, ip: str, seconds: int) -> None:
        """Block `ip` for `seconds`, then confirm the kernel really has it."""
        parsed = _parse(ip)
        if parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast:
            raise ValueError(f"refusing to block {parsed}")
        if not 0 < seconds <= MAX_SECONDS:
            raise ValueError("block time out of range")
        name, address = _element(ip)
        self._must(
            ["-f", "-"],
            f"add element {TABLE} {name} {{ {address} timeout {seconds}s }}\n",
        )
        if not self.is_blocked(address):
            raise FirewallError(f"block of {address} could not be verified")

    def unblock(self, ip: str) -> bool:
        """Remove a block. Return False if there was none."""
        name, address = _element(ip)
        if not self.is_blocked(address):
            return False
        self._must(["-f", "-"], f"delete element {TABLE} {name} {{ {address} }}\n")
        return True

    def show(self) -> str:
        return self._must(["list", "table", "inet", "aegis"])

    def remove(self) -> None:
        """Rollback: delete the AEGIS table and nothing else."""
        self._must(["-f", "-"], f"add table {TABLE}\ndelete table {TABLE}\n")
