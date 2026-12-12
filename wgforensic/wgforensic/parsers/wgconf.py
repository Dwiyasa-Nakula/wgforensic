"""Parsers for WireGuard configuration formats.

* wg / wg-quick ``.conf`` files (``[Interface]`` + one or more ``[Peer]``)
* NetworkManager keyfiles (``*.nmconnection`` with ``type=wireguard``)
* ``wg show all dump`` output (live acquisition)

Secrets are never returned in clear text when ``redact`` is True; a short
SHA-256 fingerprint is kept so identical secrets can still be correlated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..wgcrypto import decode_key, is_wg_key, public_from_private, redact_value


@dataclass
class WgPeerConf:
    public_key: str | None = None
    endpoint: str | None = None
    allowed_ips: list[str] = field(default_factory=list)
    persistent_keepalive: str | None = None
    preshared_key: str | None = None  # redacted fingerprint unless redact=False
    line: int | None = None


@dataclass
class WgConf:
    fmt: str                                   # wg-quick | networkmanager | wg-dump
    name: str | None = None
    private_key: str | None = None             # redacted unless redact=False
    public_key: str | None = None              # derived from PrivateKey
    addresses: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    listen_port: str | None = None
    mtu: str | None = None
    table: str | None = None
    fwmark: str | None = None
    hooks: dict[str, list[str]] = field(default_factory=dict)   # PreUp/PostUp/PreDown/PostDown
    peers: list[WgPeerConf] = field(default_factory=list)
    full_tunnel: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "format": self.fmt, "name": self.name, "private_key": self.private_key,
            "public_key": self.public_key, "addresses": self.addresses, "dns": self.dns,
            "listen_port": self.listen_port, "mtu": self.mtu, "table": self.table, "fwmark": self.fwmark,
            "hooks": self.hooks, "full_tunnel": self.full_tunnel,
            "peers": [p.__dict__ for p in self.peers], "warnings": self.warnings,
        }


def _split_list(v: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,;]", v) if x.strip()]


def _secret(v: str, redact: bool) -> str:
    if v.strip() == "<REDACTED>":
        return "<REDACTED>"
    return redact_value(v) if redact else v.strip()


def looks_like_wg_conf(text: str) -> bool:
    return bool(re.search(r"(?im)^\s*\[Interface\]", text)) and bool(
        re.search(r"(?im)^\s*(PrivateKey|PublicKey)\s*=", text))


def parse_wg_conf(text: str, name: str | None = None, redact: bool = True) -> WgConf:
    conf = WgConf(fmt="wg-quick", name=name)
    section = None
    peer: WgPeerConf | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\[(\w+)\]$", line)
        if m:
            section = m.group(1).lower()
            if section == "peer":
                peer = WgPeerConf(line=lineno)
                conf.peers.append(peer)
            continue
        if "=" not in line:
            continue
        key, val = (s.strip() for s in line.split("=", 1))
        k = key.lower()
        if section == "interface":
            if k == "privatekey":
                pub = public_from_private(val)
                conf.public_key = pub
                if pub is None:
                    conf.warnings.append(f"line {lineno}: PrivateKey is not a valid WireGuard key")
                conf.private_key = _secret(val, redact)
            elif k == "publickey":
                conf.public_key = val if is_wg_key(val) else None
                if conf.public_key is None:
                    conf.warnings.append(f"line {lineno}: invalid interface PublicKey")
            elif k == "address":
                conf.addresses += _split_list(val)
            elif k == "dns":
                conf.dns += _split_list(val)
            elif k == "listenport":
                conf.listen_port = val
            elif k == "mtu":
                conf.mtu = val
            elif k == "table":
                conf.table = val
            elif k == "fwmark":
                conf.fwmark = val
            elif k in ("preup", "postup", "predown", "postdown"):
                conf.hooks.setdefault(key, []).append("<REDACTED hook command>" if redact else val)
        elif section == "peer" and peer is not None:
            if k == "publickey":
                peer.public_key = val if is_wg_key(val) else None
                if peer.public_key is None:
                    conf.warnings.append(f"line {lineno}: invalid peer PublicKey")
            elif k == "endpoint":
                peer.endpoint = val
            elif k == "allowedips":
                peer.allowed_ips += _split_list(val)
            elif k == "persistentkeepalive":
                peer.persistent_keepalive = val
            elif k == "presharedkey":
                peer.preshared_key = _secret(val, redact)
    conf.full_tunnel = any(ip in ("0.0.0.0/0", "::/0") for p in conf.peers for ip in p.allowed_ips)
    return conf


def looks_like_nm_wireguard(text: str) -> bool:
    return bool(re.search(r"(?im)^\s*type\s*=\s*wireguard\s*$", text))


def parse_nmconnection(text: str, redact: bool = True) -> WgConf:
    """NetworkManager keyfile: [connection] id/type, [wireguard] private-key, [wireguard-peer.<pubkey>]."""
    conf = WgConf(fmt="networkmanager")
    section = None
    peer: WgPeerConf | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1)
            peer = None
            if section.lower().startswith("wireguard-peer."):
                pk = section.split(".", 1)[1]
                peer = WgPeerConf(public_key=pk if is_wg_key(pk) else None, line=lineno)
                conf.peers.append(peer)
            continue
        if "=" not in line:
            continue
        key, val = (s.strip() for s in line.split("=", 1))
        k = key.lower()
        sec = (section or "").lower()
        if sec == "connection":
            if k == "id":
                conf.name = val
            elif k == "interface-name" and not conf.name:
                conf.name = val
        elif sec == "wireguard":
            if k == "private-key":
                conf.public_key = public_from_private(val)
                conf.private_key = _secret(val, redact)
            elif k == "public-key":
                conf.public_key = val if is_wg_key(val) else None
            elif k == "listen-port":
                conf.listen_port = val
            elif k == "fwmark":
                conf.fwmark = val
            elif k == "mtu":
                conf.mtu = val
        elif sec in ("ipv4", "ipv6"):
            if k.startswith("address"):
                conf.addresses.append(val.split(",")[0])
            elif k == "dns":
                conf.dns += _split_list(val)
        elif peer is not None:
            if k == "endpoint":
                peer.endpoint = val
            elif k == "allowed-ips":
                peer.allowed_ips += _split_list(val)
            elif k == "persistent-keepalive":
                peer.persistent_keepalive = val
            elif k == "preshared-key":
                peer.preshared_key = _secret(val, redact)
    conf.full_tunnel = any(ip in ("0.0.0.0/0", "::/0") for p in conf.peers for ip in p.allowed_ips)
    return conf


def parse_wg_dump(text: str, redact: bool = True) -> list[dict]:
    """Parse ``wg show all dump``.

    Interface line: iface, private-key, public-key, listen-port, fwmark
    Peer line:      iface, public-key, preshared-key, endpoint, allowed-ips,
                    latest-handshake, rx, tx, persistent-keepalive
    """
    out: list[dict] = []
    for raw in text.splitlines():
        cols = raw.split("\t")
        if len(cols) == 5:
            out.append({
                "type": "interface", "interface": cols[0],
                "private_key": _secret(cols[1], redact) if cols[1] != "(none)" else None,
                "public_key": cols[2] if decode_key(cols[2]) else None,
                "listen_port": cols[3], "fwmark": cols[4],
            })
        elif len(cols) == 9:
            psk = cols[2]
            out.append({
                "type": "peer", "interface": cols[0], "public_key": cols[1],
                "has_psk": psk not in ("(none)", ""),
                "preshared_key": _secret(psk, redact) if psk not in ("(none)", "") else None,
                "endpoint": None if cols[3] == "(none)" else cols[3],
                "allowed_ips": [] if cols[4] == "(none)" else cols[4].split(","),
                "latest_handshake": int(cols[5]) if cols[5].isdigit() else 0,
                "rx_bytes": int(cols[6]) if cols[6].isdigit() else 0,
                "tx_bytes": int(cols[7]) if cols[7].isdigit() else 0,
                "persistent_keepalive": cols[8],
            })
    return out
