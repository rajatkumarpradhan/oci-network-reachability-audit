# OCI network reachability audit

Reads a VCN export and answers two questions about it: which sensitive ports
the internet can actually reach, and which network controls are not doing
anything.

A security list is easy to read one rule at a time and hard to read as a whole.
A `/24` admin range looks careful until you notice the rule below it allows
every protocol from `0.0.0.0/0`, and a subnet with no security list at all looks
like a gap in the export rather than a gap in the network.

## What it does

- Normalises security list and NSG rules: numeric protocols to names, a TCP
  rule with no port range to every port, a CIDR to internet or not.
- Reports eleven finding types, from a world-open wildcard (critical) to a
  duplicate rule (low), and never reports a subnet as exposed for a port its
  rules do not actually cover.
- Computes the sensitive-port exposure map: for each tracked port, the subnets
  whose rules let `0.0.0.0/0` in.
- Exits non-zero when anything critical or high is present, so it can gate a
  Terraform plan review.

## Quick start

```bash
python3 -m reachability.cli samples/vcn.json
python3 -m reachability.cli samples/vcn.json --format json --private-subnet bare-subnet
```

The sample export is a three subnet fixture with deliberate mistakes. Measured
output on this machine:

```
subnets             3
security lists      3
nsgs                2
findings            10 (critical 2, high 1, medium 3, low 4)
```

and the exposure map lists ten sensitive ports reachable on `private-db`
through a single wildcard rule.

## Terraform: the restricted subnet

`terraform/modules/restricted_subnet` builds the shape the audit wants to see:
a VCN, a security list with an admin port open only to an RFC1918 range, an
application port open only inside the VCN, egress limited to the VCN on 443, a
private subnet that refuses public IPs, and an NSG for later rules.

The module validates its own contract: `admin_source_cidr` must be RFC1918, so
the module refuses to open an admin port to the internet even if asked, and
both ports must be in 1-65535.

## Tests

```bash
python3 -m unittest discover -s tests -v     # 39 tests
cd terraform/environments/dev
terraform init -backend=false
terraform test                                # 4 runs, 5 assertions, 2 expected failures
```

The Python suite covers rule parsing, each finding type, the exposure map, the
sample export's exact findings and the CLI's exit codes. The Terraform tests
plan against `mock_provider "oci"` and assert on planned values, including that
the subnet prohibits public IPs.

## Deployment status

**Not deployed.** No VCN, subnet, security list or NSG in this repository has
been created in a live tenancy. The Terraform has been through `terraform
fmt -check`, `terraform validate` and `terraform test` with a mocked provider
only. The export in `samples/` is a hand-written fixture, not a dump of a real
VCN. Running this against real infrastructure needs read access to the VCN API
and an export step, neither of which is configured here.

## Layout

```
reachability/      export model, rules, exposure map, CLI
samples/           three subnet fixture with deliberate exposure
docs/              rule reference and export shape
terraform/modules/ restricted VCN and private subnet
terraform/environments/dev  environment plus mocked tests
tests/             unittest suite
```
