output "vcn_id" {
  description = "OCID of the VCN."
  value       = oci_core_vcn.this.id
}

output "vcn_cidr" {
  description = "CIDR block of the VCN."
  value       = oci_core_vcn.this.cidr_blocks[0]
}

output "security_list_id" {
  description = "OCID of the restrictive security list."
  value       = oci_core_security_list.this.id
}

output "security_list_name" {
  description = "Name of the restrictive security list."
  value       = oci_core_security_list.this.display_name
}

output "admin_source_cidr" {
  description = "The only CIDR allowed to reach the admin port."
  value       = var.admin_source_cidr
}

output "subnet_id" {
  description = "OCID of the private subnet."
  value       = oci_core_subnet.this.id
}

output "subnet_prohibits_public_ip" {
  description = "Whether the subnet refuses public IPs."
  value       = oci_core_subnet.this.prohibit_public_ip_on_vnic
}

output "nsg_id" {
  description = "OCID of the application NSG."
  value       = oci_core_network_security_group.this.id
}
