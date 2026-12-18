# Audit rules

The audit reads a VCN export (JSON) and reasons about what the rules actually
allow, not about what the console calls them. Two questions drive it: which
sensitive ports can the internet reach, and which controls are decoration.

| Code | Severity | What it catches |
| --- | --- | --- |
| `WORLD_OPEN_ALL_PORTS` | critical | An ingress rule that allows every protocol, or every port, from `0.0.0.0/0`. |
| `WORLD_OPEN_SENSITIVE_PORT` | critical / high | `0.0.0.0/0` reaching one of the tracked sensitive ports. Critical for 22 and 3389, high for the database and cache ports. A wide range that spans a sensitive port is reported once per port it covers. |
| `ADMIN_PORT_FROM_PUBLIC_CIDR` | high | An admin port open to a CIDR that is not RFC1918. |
| `UNRESTRICTED_EGRESS` | medium | Egress to every destination, so a compromised host can call out anywhere. |
| `STATELESS_RULE_ON_SENSITIVE_PORT` | medium | A stateless ingress rule, which needs a matching egress rule for return traffic and is usually a mistake. |
| `DANGLING_REFERENCE` | high | A subnet pointing at a security list or NSG that is not in the export. |
| `SUBNET_WITHOUT_SECURITY_LIST` | medium | A subnet with no security list and no NSG, so only the VCN default applies. |
| `PUBLIC_IP_ALLOWED_ON_PRIVATE_SUBNET` | medium | A subnet the operator calls private that still allows public IPs (only reported for subnets passed with `--private-subnet`). |
| `DUPLICATE_RULE` | low | The same protocol, source and port range listed more than once. |
| `UNUSED_SECURITY_LIST` | low | A security list or NSG attached to no subnet in the export. |
| `EMPTY_SECURITY_LIST` | low | A security list with no rules at all. |

Tracked sensitive ports: 22 ssh, 23 telnet, 3389 rdp, 3306 mysql, 5432 postgres,
1521 oracle, 1433 mssql, 6379 redis, 9200 elasticsearch, 27017 mongodb.

## How a rule is read

OCI stores a security list rule as a protocol plus an optional TCP/UDP port
range and a source CIDR. The audit normalises the numeric protocols (`6` tcp,
`17` udp, `1` icmp) and treats a TCP rule with no port range as every port,
which is what the service does. A CIDR counts as the internet only when its
prefix length is zero, so `0.0.0.0/1` is not reported as world-open even though
it is nearly as bad: that is deliberate, because the finding text should be
literally true.

## Export shape

```json
{
  "id": "ocid1.vcn.oc1.ap-mumbai-1.example",
  "display_name": "prod-vcn",
  "cidr_blocks": ["10.20.0.0/16"],
  "security_lists": [
    {
      "id": "ocid1.securitylist.oc1..web",
      "display_name": "web-sl",
      "ingress_rules": [
        { "protocol": "6", "source": "0.0.0.0/0", "port_min": 443, "port_max": 443 }
      ],
      "egress_rules": [{ "protocol": "all", "destination": "0.0.0.0/0" }]
    }
  ],
  "network_security_groups": [
    { "id": "ocid1.networksecuritygroup.oc1..app", "display_name": "app-nsg", "ingress_rules": [], "egress_rules": [] }
  ],
  "subnets": [
    {
      "id": "ocid1.subnet.oc1..public",
      "display_name": "public-web",
      "cidr_block": "10.20.1.0/24",
      "security_list_ids": ["ocid1.securitylist.oc1..web"],
      "nsg_ids": [],
      "prohibit_public_ip": false
    }
  ]
}
```

Any exporter that can write this shape works: the CLI only reads the file.

## Exit codes

`0` when nothing critical or high was found, `1` when something was, `2` when
the export cannot be read. Medium and low findings are reported without
failing the run.
