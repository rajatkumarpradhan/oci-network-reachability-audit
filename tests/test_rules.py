"""Tests for the VCN export parser and the reachability rules."""

import copy
import os
import unittest

from reachability.model import ExportError, Rule, SENSITIVE_PORTS, Vcn, load_vcn
from reachability.rules import (
    ADMIN_FROM_OUTSIDE,
    DANGLING_REFERENCE,
    DUPLICATE_RULE,
    EMPTY_SECURITY_LIST,
    PUBLIC_IP_ALLOWED,
    STATELESS_SENSITIVE,
    SUBNET_WITHOUT_SECURITY_LIST,
    UNRESTRICTED_EGRESS,
    UNUSED_SECURITY_LIST,
    WORLD_OPEN_ALL,
    WORLD_OPEN_SENSITIVE,
    audit,
    reachable_subnets,
    sensitive_exposure,
)

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "..", "samples", "vcn.json")

BASE = {
    "id": "ocid1.vcn.oc1..v",
    "display_name": "test-vcn",
    "cidr_blocks": ["10.0.0.0/16"],
    "security_lists": [
        {
            "id": "sl-1",
            "display_name": "sl-1",
            "ingress_rules": [{"protocol": "6", "source": "10.0.0.0/16", "port_min": 443, "port_max": 443}],
            "egress_rules": [],
        }
    ],
    "network_security_groups": [],
    "subnets": [
        {
            "id": "subnet-1",
            "display_name": "subnet-1",
            "cidr_block": "10.0.1.0/24",
            "security_list_ids": ["sl-1"],
            "nsg_ids": [],
            "prohibit_public_ip": True,
        }
    ],
}


def vcn(**overrides):
    raw = copy.deepcopy(BASE)
    raw.update(overrides)
    return Vcn.from_dict(raw)


def codes(report):
    return sorted(report.codes())


class RulePrimitiveTest(unittest.TestCase):
    def test_a_tcp_rule_covers_its_range(self):
        rule = Rule("INGRESS", "tcp", source="0.0.0.0/0", port_min=22, port_max=22)
        self.assertTrue(rule.covers_port(22))
        self.assertFalse(rule.covers_port(23))

    def test_a_tcp_rule_without_ports_covers_everything(self):
        rule = Rule("INGRESS", "tcp", source="0.0.0.0/0")
        self.assertTrue(rule.covers_port(443))
        self.assertTrue(rule.covers_all_ports())

    def test_an_all_protocol_rule_covers_everything(self):
        rule = Rule("INGRESS", "all", source="0.0.0.0/0")
        self.assertTrue(rule.covers_all_ports())

    def test_a_narrow_range_does_not_cover_everything(self):
        rule = Rule("INGRESS", "tcp", source="0.0.0.0/0", port_min=80, port_max=443)
        self.assertFalse(rule.covers_all_ports())

    def test_world_and_private_detection(self):
        self.assertTrue(Rule("INGRESS", "tcp", source="0.0.0.0/0").source_is_world())
        self.assertFalse(Rule("INGRESS", "tcp", source="10.1.0.0/16").source_is_world())
        self.assertTrue(Rule("INGRESS", "tcp", source="10.1.0.0/16").source_is_private())
        self.assertTrue(Rule("INGRESS", "tcp", source="192.168.4.0/24").source_is_private())
        self.assertFalse(Rule("INGRESS", "tcp", source="203.0.113.0/24").source_is_private())
        self.assertFalse(Rule("INGRESS", "tcp", source="not-a-cidr").source_is_world())

    def test_numeric_protocols_are_translated(self):
        self.assertEqual(Rule.from_dict({"protocol": "6"}, "INGRESS").protocol, "tcp")
        self.assertEqual(Rule.from_dict({"protocol": "17"}, "INGRESS").protocol, "udp")
        self.assertEqual(Rule.from_dict({"protocol": "1"}, "INGRESS").protocol, "icmp")


class CleanExportTest(unittest.TestCase):
    def test_a_restricted_export_has_no_findings(self):
        self.assertEqual(audit(vcn()).findings, ())

    def test_a_restricted_export_does_not_block(self):
        self.assertFalse(audit(vcn()).blocking)


class ExposureRuleTest(unittest.TestCase):
    def _with_ingress(self, *rules):
        return vcn(
            security_lists=[
                {"id": "sl-1", "display_name": "sl-1", "ingress_rules": list(rules), "egress_rules": []}
            ]
        )

    def test_ssh_open_to_the_world_is_critical(self):
        report = audit(self._with_ingress({"protocol": "6", "source": "0.0.0.0/0", "port_min": 22, "port_max": 22}))
        self.assertEqual(codes(report), [WORLD_OPEN_SENSITIVE])
        self.assertEqual(report.findings[0].severity, "critical")
        self.assertTrue(report.blocking)

    def test_mysql_open_to_the_world_is_high(self):
        report = audit(self._with_ingress({"protocol": "6", "source": "0.0.0.0/0", "port_min": 3306, "port_max": 3306}))
        self.assertEqual(codes(report), [WORLD_OPEN_SENSITIVE])
        self.assertEqual(report.findings[0].severity, "high")

    def test_a_wide_range_covering_a_sensitive_port_is_reported(self):
        report = audit(self._with_ingress({"protocol": "6", "source": "0.0.0.0/0", "port_min": 20, "port_max": 25}))
        # the range covers both ssh and telnet
        self.assertEqual(codes(report), [WORLD_OPEN_SENSITIVE, WORLD_OPEN_SENSITIVE])
        details = " ".join(finding.detail for finding in report.findings)
        self.assertIn("22 (ssh)", details)
        self.assertIn("23 (telnet)", details)

    def test_every_protocol_from_the_world_is_critical(self):
        report = audit(self._with_ingress({"protocol": "all", "source": "0.0.0.0/0"}))
        self.assertEqual(codes(report), [WORLD_OPEN_ALL])
        self.assertEqual(report.findings[0].severity, "critical")

    def test_every_port_from_the_world_is_critical(self):
        report = audit(self._with_ingress({"protocol": "6", "source": "0.0.0.0/0", "port_min": 0, "port_max": 65535}))
        self.assertEqual(codes(report), [WORLD_OPEN_ALL])

    def test_admin_port_from_a_public_cidr_is_high(self):
        report = audit(self._with_ingress({"protocol": "6", "source": "203.0.113.0/24", "port_min": 3389, "port_max": 3389}))
        self.assertEqual(codes(report), [ADMIN_FROM_OUTSIDE])
        self.assertEqual(report.findings[0].severity, "high")

    def test_admin_port_from_a_private_cidr_is_fine(self):
        report = audit(self._with_ingress({"protocol": "6", "source": "10.5.0.0/16", "port_min": 22, "port_max": 22}))
        self.assertEqual(report.findings, ())

    def test_stateless_sensitive_rule_is_medium(self):
        report = audit(
            self._with_ingress({"protocol": "6", "source": "0.0.0.0/0", "port_min": 8080, "port_max": 8080, "stateless": True})
        )
        self.assertEqual(codes(report), [STATELESS_SENSITIVE])

    def test_duplicate_rules_are_reported_once(self):
        rule = {"protocol": "6", "source": "10.0.0.0/16", "port_min": 443, "port_max": 443}
        report = audit(self._with_ingress(rule, dict(rule)))
        self.assertEqual(codes(report), [DUPLICATE_RULE])

    def test_unrestricted_egress_is_medium(self):
        built = vcn(
            security_lists=[
                {
                    "id": "sl-1",
                    "display_name": "sl-1",
                    "ingress_rules": [{"protocol": "6", "source": "10.0.0.0/16", "port_min": 443, "port_max": 443}],
                    "egress_rules": [{"protocol": "all", "destination": "0.0.0.0/0"}],
                }
            ]
        )
        report = audit(built)
        self.assertEqual(codes(report), [UNRESTRICTED_EGRESS])
        self.assertEqual(report.findings[0].severity, "medium")


class StructureRuleTest(unittest.TestCase):
    def test_unused_security_list(self):
        built = vcn(
            security_lists=[
                {"id": "sl-1", "display_name": "sl-1", "ingress_rules": [{"protocol": "6", "source": "10.0.0.0/16", "port_min": 443, "port_max": 443}], "egress_rules": []},
                {"id": "sl-2", "display_name": "sl-2", "ingress_rules": [{"protocol": "6", "source": "10.0.0.0/16", "port_min": 443, "port_max": 443}], "egress_rules": []},
            ]
        )
        report = audit(built)
        self.assertEqual(codes(report), [UNUSED_SECURITY_LIST])
        self.assertEqual(report.findings[0].subject, "sl-2")

    def test_empty_security_list(self):
        built = vcn(
            security_lists=[{"id": "sl-1", "display_name": "sl-1", "ingress_rules": [], "egress_rules": []}]
        )
        report = audit(built)
        self.assertIn(EMPTY_SECURITY_LIST, report.codes())

    def test_subnet_without_any_control(self):
        built = vcn(
            subnets=[{"id": "s", "display_name": "bare", "cidr_block": "10.0.9.0/24", "security_list_ids": [], "nsg_ids": []}]
        )
        report = audit(built)
        self.assertIn(SUBNET_WITHOUT_SECURITY_LIST, report.codes())

    def test_dangling_security_list_reference(self):
        built = vcn(
            subnets=[{"id": "s", "display_name": "s", "cidr_block": "10.0.1.0/24", "security_list_ids": ["sl-1", "sl-ghost"]}]
        )
        report = audit(built)
        self.assertEqual(codes(report), [DANGLING_REFERENCE])
        self.assertEqual(report.findings[0].severity, "high")

    def test_dangling_nsg_reference(self):
        built = vcn(
            subnets=[{"id": "s", "display_name": "s", "cidr_block": "10.0.1.0/24", "security_list_ids": ["sl-1"], "nsg_ids": ["nsg-ghost"]}]
        )
        report = audit(built)
        self.assertEqual(codes(report), [DANGLING_REFERENCE])

    def test_public_ip_on_a_declared_private_subnet(self):
        report = audit(vcn(), private_subnet_names=("subnet-1",))
        self.assertEqual(codes(report), [PUBLIC_IP_ALLOWED])
        self.assertEqual(report.findings[0].severity, "medium")

    def test_unused_nsg(self):
        built = vcn(
            network_security_groups=[{"id": "nsg-1", "display_name": "nsg-1", "ingress_rules": [], "egress_rules": []}]
        )
        report = audit(built)
        self.assertIn(UNUSED_SECURITY_LIST, report.codes())


class SampleExportTest(unittest.TestCase):
    def setUp(self):
        self.vcn = load_vcn(SAMPLE)
        self.report = audit(self.vcn)

    def test_the_sample_loads_its_topology(self):
        self.assertEqual(len(self.vcn.subnets), 3)
        self.assertEqual(len(self.vcn.security_lists), 3)
        self.assertEqual(len(self.vcn.nsgs), 2)

    def test_the_sample_reports_ten_findings(self):
        self.assertEqual(len(self.report.findings), 10)
        self.assertEqual(self.report.severity_counts()["critical"], 2)
        self.assertTrue(self.report.blocking)

    def test_ssh_is_reachable_on_the_public_subnet(self):
        self.assertIn("public-web", reachable_subnets(self.vcn, 22))

    def test_the_wildcard_rule_exposes_every_sensitive_port(self):
        exposure = sensitive_exposure(self.vcn)
        self.assertEqual(set(exposure), set(SENSITIVE_PORTS))
        self.assertIn("private-db", exposure[1521])

    def test_a_port_nobody_opened_is_not_reachable(self):
        # the wildcard rule on db-sl covers every port, so only the web subnet is clear
        self.assertNotIn("public-web", reachable_subnets(self.vcn, 9000))
        self.assertEqual(reachable_subnets(self.vcn, 9000), ["private-db"])


class LoaderTest(unittest.TestCase):
    def test_missing_file(self):
        with self.assertRaises(ExportError):
            load_vcn("/nonexistent/vcn.json")

    def test_export_without_a_vcn_id(self):
        with self.assertRaises(ExportError):
            Vcn.from_dict({"subnets": []})

    def test_subnet_without_a_cidr_block(self):
        with self.assertRaises(ExportError):
            Vcn.from_dict({"id": "v", "subnets": [{"id": "s"}]})

    def test_security_list_without_an_id(self):
        with self.assertRaises(ExportError):
            Vcn.from_dict({"id": "v", "security_lists": [{"display_name": "x"}]})


if __name__ == "__main__":
    unittest.main()
