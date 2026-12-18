# Unit tests for the restricted subnet module. The provider is mocked, so the
# tests plan the resources and assert on planned values without credentials.
mock_provider "oci" {}

variables {
  tenancy_ocid   = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region         = "ap-mumbai-1"
  compartment_id = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

run "plans_a_private_subnet" {
  command = plan

  assert {
    condition     = module.restricted_subnet.security_list_name == "app-vcn-private-sl"
    error_message = "the security list should be named after the VCN."
  }

  assert {
    condition     = module.restricted_subnet.admin_source_cidr == "10.20.0.0/16"
    error_message = "the admin port should only accept the configured RFC1918 range."
  }

  assert {
    condition     = module.restricted_subnet.subnet_prohibits_public_ip == true
    error_message = "the subnet must refuse public IPs."
  }

  assert {
    condition     = module.restricted_subnet.vcn_cidr == "10.20.0.0/16"
    error_message = "the VCN should use the configured CIDR."
  }
}

run "honours_a_custom_admin_range" {
  command = plan

  variables {
    admin_source_cidr = "192.168.50.0/24"
    admin_port        = 3389
  }

  assert {
    condition     = module.restricted_subnet.admin_source_cidr == "192.168.50.0/24"
    error_message = "a custom private admin range should be accepted."
  }
}

run "rejects_a_public_admin_range" {
  command = plan

  variables {
    admin_source_cidr = "0.0.0.0/0"
  }

  expect_failures = [var.admin_source_cidr]
}

run "rejects_an_out_of_range_port" {
  command = plan

  variables {
    app_port = 70000
  }

  expect_failures = [var.app_port]
}
