resource "oci_core_vcn" "this" {
  compartment_id = var.compartment_id
  cidr_blocks    = [var.vcn_cidr]
  display_name   = var.vcn_name
  dns_label      = "appvcn"
  freeform_tags  = var.freeform_tags
}

resource "oci_core_security_list" "this" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.vcn_name}-private-sl"
  freeform_tags  = var.freeform_tags

  # admin port from the RFC1918 range only
  ingress_security_rules {
    protocol = "6"
    source   = var.admin_source_cidr

    tcp_options {
      min = var.admin_port
      max = var.admin_port
    }
  }

  # application port from inside the VCN only
  ingress_security_rules {
    protocol = "6"
    source   = var.vcn_cidr

    tcp_options {
      min = var.app_port
      max = var.app_port
    }
  }

  # egress limited to the VCN, so a compromised host cannot call out at will
  egress_security_rules {
    protocol    = "6"
    destination = var.vcn_cidr

    tcp_options {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_network_security_group" "this" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.vcn_name}-app-nsg"
  freeform_tags  = var.freeform_tags
}

resource "oci_core_subnet" "this" {
  compartment_id             = var.compartment_id
  vcn_id                     = oci_core_vcn.this.id
  cidr_block                 = var.subnet_cidr
  display_name               = var.subnet_name
  dns_label                  = "private"
  prohibit_public_ip_on_vnic = true
  security_list_ids          = [oci_core_security_list.this.id]
  freeform_tags              = var.freeform_tags
}
