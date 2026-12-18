"""Reachability findings for a VCN export."""

from __future__ import annotations

from dataclasses import dataclass

from .model import (
    ADMIN_PORTS,
    SENSITIVE_PORTS,
    Finding,
    Rule,
    SecurityList,
    Subnet,
    Vcn,
)

WORLD_OPEN_SENSITIVE = "WORLD_OPEN_SENSITIVE_PORT"
WORLD_OPEN_ALL = "WORLD_OPEN_ALL_PORTS"
ADMIN_FROM_OUTSIDE = "ADMIN_PORT_FROM_PUBLIC_CIDR"
DUPLICATE_RULE = "DUPLICATE_RULE"
UNUSED_SECURITY_LIST = "UNUSED_SECURITY_LIST"
EMPTY_SECURITY_LIST = "EMPTY_SECURITY_LIST"
SUBNET_WITHOUT_SECURITY_LIST = "SUBNET_WITHOUT_SECURITY_LIST"
DANGLING_REFERENCE = "DANGLING_REFERENCE"
STATELESS_SENSITIVE = "STATELESS_RULE_ON_SENSITIVE_PORT"
PUBLIC_IP_ALLOWED = "PUBLIC_IP_ALLOWED_ON_PRIVATE_SUBNET"
UNRESTRICTED_EGRESS = "UNRESTRICTED_EGRESS"


@dataclass(frozen=True)
class AuditReport:
    findings: tuple[Finding, ...]
    vcn: Vcn

    def codes(self) -> list[str]:
        return [finding.code for finding in self.findings]

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def blocking(self) -> bool:
        counts = self.severity_counts()
        return counts["critical"] > 0 or counts["high"] > 0

    def findings_for(self, subject: str) -> tuple[Finding, ...]:
        return tuple(finding for finding in self.findings if finding.subject == subject)


def audit(vcn: Vcn, private_subnet_names: tuple[str, ...] = ()) -> AuditReport:
    findings: list[Finding] = []
    used_security_lists: set[str] = set()
    used_nsgs: set[str] = set()

    for subnet in vcn.subnets:
        for security_list_id in subnet.security_list_ids:
            used_security_lists.add(security_list_id)
            if vcn.security_list(security_list_id) is None:
                findings.append(
                    Finding(
                        code=DANGLING_REFERENCE,
                        severity="high",
                        detail=f"subnet {subnet.display_name} references security list {security_list_id}, which is not in the export",
                        subject=subnet.display_name,
                    )
                )
        for nsg_id in subnet.nsg_ids:
            used_nsgs.add(nsg_id)
            if vcn.nsg(nsg_id) is None:
                findings.append(
                    Finding(
                        code=DANGLING_REFERENCE,
                        severity="high",
                        detail=f"subnet {subnet.display_name} references NSG {nsg_id}, which is not in the export",
                        subject=subnet.display_name,
                    )
                )
        if not subnet.security_list_ids and not subnet.nsg_ids:
            findings.append(
                Finding(
                    code=SUBNET_WITHOUT_SECURITY_LIST,
                    severity="medium",
                    detail=f"subnet {subnet.display_name} has no security list and no NSG, so only the VCN default applies",
                    subject=subnet.display_name,
                )
            )
        if subnet.prohibit_public_ip and subnet.display_name in private_subnet_names:
            findings.append(
                Finding(
                    code=PUBLIC_IP_ALLOWED,
                    severity="medium",
                    detail=f"subnet {subnet.display_name} is declared private but still allows public IPs",
                    subject=subnet.display_name,
                )
            )

    for security_list in vcn.security_lists:
        if security_list.id not in used_security_lists:
            findings.append(
                Finding(
                    code=UNUSED_SECURITY_LIST,
                    severity="low",
                    detail=f"security list {security_list.display_name} is attached to no subnet in the export",
                    subject=security_list.display_name,
                )
            )
        if not security_list.ingress and not security_list.egress:
            findings.append(
                Finding(
                    code=EMPTY_SECURITY_LIST,
                    severity="low",
                    detail=f"security list {security_list.display_name} has no rules",
                    subject=security_list.display_name,
                )
            )
        findings.extend(_rule_findings(security_list.display_name, security_list.ingress, security_list.egress))

    for nsg in vcn.nsgs:
        if nsg.id not in used_nsgs:
            findings.append(
                Finding(
                    code=UNUSED_SECURITY_LIST,
                    severity="low",
                    detail=f"NSG {nsg.display_name} is attached to no subnet in the export",
                    subject=nsg.display_name,
                )
            )
        findings.extend(_rule_findings(nsg.display_name, nsg.ingress, nsg.egress))

    return AuditReport(findings=tuple(findings), vcn=vcn)


def _rule_findings(subject: str, ingress: tuple[Rule, ...], egress: tuple[Rule, ...]) -> list[Finding]:
    findings: list[Finding] = []

    seen: dict[tuple, int] = {}
    for rule in ingress:
        key = (rule.protocol, rule.cidr, rule.port_min, rule.port_max)
        seen[key] = seen.get(key, 0) + 1
    for key, count in seen.items():
        if count > 1:
            findings.append(
                Finding(
                    code=DUPLICATE_RULE,
                    severity="low",
                    detail=f"{count} identical ingress rules for protocol {key[0]} from {key[1]} ports {key[2]}-{key[3]}",
                    subject=subject,
                )
            )

    for rule in ingress:
        if rule.protocol == "all" and rule.source_is_world():
            findings.append(
                Finding(
                    code=WORLD_OPEN_ALL,
                    severity="critical",
                    detail="an ingress rule allows every protocol from 0.0.0.0/0",
                    subject=subject,
                )
            )
            continue
        if not rule.source_is_world():
            for port, service in ADMIN_PORTS.items():
                if rule.covers_port(port) and not rule.source_is_private():
                    findings.append(
                        Finding(
                            code=ADMIN_FROM_OUTSIDE,
                            severity="high",
                            detail=f"admin port {port} ({service}) is open to {rule.cidr}, which is not an RFC1918 range",
                            subject=subject,
                        )
                    )
            continue
        if rule.covers_all_ports():
            findings.append(
                Finding(
                    code=WORLD_OPEN_ALL,
                    severity="critical",
                    detail=f"an ingress rule allows ports {rule.port_min or 'all'}-{rule.port_max or 'all'} from 0.0.0.0/0",
                    subject=subject,
                )
            )
            continue
        for port, service in SENSITIVE_PORTS.items():
            if rule.covers_port(port):
                findings.append(
                    Finding(
                        code=WORLD_OPEN_SENSITIVE,
                        severity="critical" if port in ADMIN_PORTS else "high",
                        detail=f"port {port} ({service}) is open to 0.0.0.0/0",
                        subject=subject,
                    )
                )
        if rule.stateless:
            findings.append(
                Finding(
                    code=STATELESS_SENSITIVE,
                    severity="medium",
                    detail="the ingress rule is stateless, so return traffic needs its own egress rule",
                    subject=subject,
                )
            )

    for rule in egress:
        if rule.protocol == "all" and rule.cidr == "0.0.0.0/0":
            findings.append(
                Finding(
                    code=UNRESTRICTED_EGRESS,
                    severity="medium",
                    detail="egress allows every protocol to 0.0.0.0/0, so a compromised host can call out anywhere",
                    subject=subject,
                )
            )
    return findings


def reachable_subnets(vcn: Vcn, port: int, source: str = "0.0.0.0/0") -> list[str]:
    """Subnets whose security lists let ``source`` reach ``port``."""

    reachable: list[str] = []
    for subnet in vcn.subnets:
        for security_list_id in subnet.security_list_ids:
            security_list: SecurityList | None = vcn.security_list(security_list_id)
            if security_list is None:
                continue
            for rule in security_list.ingress:
                if rule.cidr == source and rule.covers_port(port):
                    reachable.append(subnet.display_name)
                    break
    return sorted(set(reachable))


def sensitive_exposure(vcn: Vcn) -> dict[int, list[str]]:
    """Sensitive ports reachable from the internet, and the subnets behind them."""

    exposure: dict[int, list[str]] = {}
    for port in sorted(SENSITIVE_PORTS):
        subnets = reachable_subnets(vcn, port)
        if subnets:
            exposure[port] = subnets
    return exposure
