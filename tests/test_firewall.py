"""Tests for the firewall adapter. No real firewall is touched."""

import subprocess

import pytest

from aegis.enforcement.nftables import SETUP, FirewallError, NftFirewall


class FakeNft:
    def __init__(self, fail: str = "") -> None:
        self.calls: list[tuple[list[str], str | None]] = []
        self.fail = fail

    def __call__(
        self, args: list[str], text: str | None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((args, text))
        code = 1 if self.fail and self.fail in f"{args} {text}" else 0
        return subprocess.CompletedProcess(args, code, "", "denied")


def test_setup_never_flushes_the_ruleset() -> None:
    assert "flush ruleset" not in SETUP
    assert [line for line in SETUP.splitlines() if "flush" in line] == [
        "flush chain inet aegis input"
    ]


def test_block_has_timeout_and_is_verified() -> None:
    nft = FakeNft()
    NftFirewall(nft).block("192.0.2.1", 600)
    assert "192.0.2.1 timeout 600s" in nft.calls[0][1]
    assert nft.calls[1][0][1:3] == ["get", "element"]


def test_ipv6_uses_its_own_set() -> None:
    nft = FakeNft()
    NftFirewall(nft).block("2001:db8::1", 60)
    assert "blocked6" in nft.calls[0][1]


@pytest.mark.parametrize("failing", ["add element", "get"])
def test_failures_are_reported(failing: str) -> None:
    with pytest.raises(FirewallError):
        NftFirewall(FakeNft(failing)).block("192.0.2.1", 60)


@pytest.mark.parametrize(
    "ip", ["127.0.0.1", "::1", "0.0.0.0", "1.2.3.4; flush ruleset", "fe80::1%x"]
)
def test_dangerous_addresses_never_reach_nft(ip: str) -> None:
    nft = FakeNft()
    with pytest.raises(ValueError):
        NftFirewall(nft).block(ip, 60)
    assert nft.calls == []


@pytest.mark.parametrize("seconds", [0, -1, 700_000])
def test_bad_durations(seconds: int) -> None:
    with pytest.raises(ValueError):
        NftFirewall(FakeNft()).block("192.0.2.1", seconds)


def test_unblock_when_not_blocked() -> None:
    assert NftFirewall(FakeNft("get")).unblock("192.0.2.1") is False
