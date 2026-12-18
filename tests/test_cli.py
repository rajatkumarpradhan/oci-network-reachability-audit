"""Tests for the reachability audit CLI."""

import contextlib
import io
import json
import os
import unittest

from reachability.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "..", "samples", "vcn.json")


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_the_sample_export_blocks(self):
        code, output, _ = run([SAMPLE])
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("findings            10", output)
        self.assertIn("internet-reachable sensitive ports", output)

    def test_json_output_lists_exposure(self):
        code, output, _ = run([SAMPLE, "--format", "json"])
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(output)
        self.assertEqual(payload["vcn"], "prod-vcn")
        self.assertEqual(payload["subnets"], 3)
        self.assertTrue(payload["blocking"])
        self.assertEqual(payload["severity"]["critical"], 2)
        self.assertIn("22", payload["sensitive_exposure"])
        self.assertIn("public-web", payload["sensitive_exposure"]["22"])

    def test_private_subnet_flag_reports_public_ip_exposure(self):
        _, output, _ = run([SAMPLE, "--format", "json", "--private-subnet", "bare-subnet"])
        payload = json.loads(output)
        self.assertIn("PUBLIC_IP_ALLOWED_ON_PRIVATE_SUBNET", [finding["code"] for finding in payload["findings"]])

    def test_a_missing_export_exits_with_usage(self):
        code, output, err = run(["/nonexistent/vcn.json"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(output, "")
        self.assertIn("export not found", err)

    def test_an_export_without_a_vcn_id_exits_with_usage(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write('{"subnets": []}')
        self.addCleanup(os.unlink, handle.name)
        code, _, err = run([handle.name])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("needs a VCN with an id", err)


if __name__ == "__main__":
    unittest.main()
