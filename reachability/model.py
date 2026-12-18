"""Parse a VCN export into subnets, security lists and network security groups.

The export is the JSON shape produced by walking the VCN API by hand: one
subnet list, one security list list, one NSG list. No SDK, no network.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass, field
from pathlib import Path

ANY = "0.0.0.0/0"
SENSITIVE_PORTS = {
    22: "ssh",
    23: "telnet",
    3389: "rdp",
    3306: "mysql",
    5432: "postgres",
    1521: "oracle",
    1433: "mssql",
    6379: "redis",
    9200: "elasticsearch",
    27017: "mongodb",
}
ADMIN_PORTS = {22: "ssh", 3389: "rdp"}


class ExportError(ValueError):
    """Raised when the VCN export cannot be read."""


@dataclass(frozen=True)
class Rule:
    direction: str
    protocol: str
    source: str = ""
    destination: str = ""
    port_min: int | None = None
    port_max: int | None = None
    stateless: bool = False

    @property
    def cidr(self) -> str:
        return self.source if self.direction == "INGRESS" else self.destination

    def covers_port(self, port: int) -> bool:
        if self.protocol == "all" or self.port_min is None:
            return True
        upper = self.port_max if self.port_max is not None else self.port_min
        return self.port_min <= port <= upper

    def covers_all_ports(self) -> bool:
        if self.protocol == "all" or self.port_min is None:
            return True
        return self.port_min <= 1 and self.port_max is not None and self.port_max >= 65535

    def source_is_world(self) -> bool:
        try:
            return ipaddress.ip_network(self.cidr, strict=False).prefixlen == 0
        except ValueError:
            return False

    def source_is_private(self) -> bool:
        try:
            network = ipaddress.ip_network(self.cidr, strict=False)
        except ValueError:
            return False
        return any(
            network.subnet_of(private)
            for private in (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16"))
        )

    @classmethod
    def from_dict(cls, raw: MappingABC, direction: str) -> "Rule":
        protocol = str(raw.get("protocol") or "all").strip().lower()
        if protocol == "6":
            protocol = "tcp"
        elif protocol == "17":
            protocol = "udp"
        elif protocol == "1":
            protocol = "icmp"
        port_min = raw.get("port_min")
        port_max = raw.get("port_max")
        return cls(
            direction=direction,
            protocol=protocol,
            source=str(raw.get("source") or ""),
            destination=str(raw.get("destination") or ""),
            port_min=None if port_min in (None, "") else int(port_min),
            port_max=None if port_max in (None, "") else int(port_max),
            stateless=bool(raw.get("stateless") or False),
        )


@dataclass(frozen=True)
class SecurityList:
    id: str
    display_name: str
    ingress: tuple[Rule, ...] = ()
    egress: tuple[Rule, ...] = ()

    @classmethod
    def from_dict(cls, raw: MappingABC) -> "SecurityList":
        if not raw.get("id"):
            raise ExportError("a security list is missing its id")
        return cls(
            id=str(raw["id"]),
            display_name=str(raw.get("display_name") or raw["id"]),
            ingress=tuple(Rule.from_dict(rule, "INGRESS") for rule in raw.get("ingress_rules") or []),
            egress=tuple(Rule.from_dict(rule, "EGRESS") for rule in raw.get("egress_rules") or []),
        )


@dataclass(frozen=True)
class NetworkSecurityGroup:
    id: str
    display_name: str
    ingress: tuple[Rule, ...] = ()
    egress: tuple[Rule, ...] = ()

    @classmethod
    def from_dict(cls, raw: MappingABC) -> "NetworkSecurityGroup":
        if not raw.get("id"):
            raise ExportError("a network security group is missing its id")
        return cls(
            id=str(raw["id"]),
            display_name=str(raw.get("display_name") or raw["id"]),
            ingress=tuple(Rule.from_dict(rule, "INGRESS") for rule in raw.get("ingress_rules") or []),
            egress=tuple(Rule.from_dict(rule, "EGRESS") for rule in raw.get("egress_rules") or []),
        )


@dataclass(frozen=True)
class Subnet:
    id: str
    display_name: str
    cidr_block: str
    security_list_ids: tuple[str, ...] = ()
    nsg_ids: tuple[str, ...] = ()
    prohibit_public_ip: bool = False

    @classmethod
    def from_dict(cls, raw: MappingABC) -> "Subnet":
        if not raw.get("id") or not raw.get("cidr_block"):
            raise ExportError("a subnet needs an id and a cidr_block")
        return cls(
            id=str(raw["id"]),
            display_name=str(raw.get("display_name") or raw["id"]),
            cidr_block=str(raw["cidr_block"]),
            security_list_ids=tuple(str(value) for value in raw.get("security_list_ids") or []),
            nsg_ids=tuple(str(value) for value in raw.get("nsg_ids") or []),
            prohibit_public_ip=bool(raw.get("prohibit_public_ip") or False),
        )


@dataclass(frozen=True)
class Vcn:
    id: str
    display_name: str
    cidr_blocks: tuple[str, ...] = ()
    subnets: tuple[Subnet, ...] = ()
    security_lists: tuple[SecurityList, ...] = ()
    nsgs: tuple[NetworkSecurityGroup, ...] = ()
    security_list_index: Mapping[str, SecurityList] = field(default_factory=dict)
    nsg_index: Mapping[str, NetworkSecurityGroup] = field(default_factory=dict)

    def security_list(self, security_list_id: str) -> SecurityList | None:
        return self.security_list_index.get(security_list_id)

    def nsg(self, nsg_id: str) -> NetworkSecurityGroup | None:
        return self.nsg_index.get(nsg_id)

    @classmethod
    def from_dict(cls, raw: MappingABC) -> "Vcn":
        if not isinstance(raw, MappingABC) or not raw.get("id"):
            raise ExportError("the export needs a VCN with an id")
        security_lists = tuple(SecurityList.from_dict(entry) for entry in raw.get("security_lists") or [])
        nsgs = tuple(NetworkSecurityGroup.from_dict(entry) for entry in raw.get("network_security_groups") or [])
        return cls(
            id=str(raw["id"]),
            display_name=str(raw.get("display_name") or raw["id"]),
            cidr_blocks=tuple(str(value) for value in raw.get("cidr_blocks") or []),
            subnets=tuple(Subnet.from_dict(entry) for entry in raw.get("subnets") or []),
            security_lists=security_lists,
            nsgs=nsgs,
            security_list_index={entry.id: entry for entry in security_lists},
            nsg_index={entry.id: entry for entry in nsgs},
        )


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    detail: str
    subject: str


def load_vcn(path: str | Path) -> Vcn:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ExportError(f"export not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ExportError(f"export is not valid JSON: {exc}") from exc
    return Vcn.from_dict(raw)
