output "vcn_id" {
  description = "OCID of the VCN."
  value       = module.restricted_subnet.vcn_id
}

output "security_list_name" {
  description = "Name of the restrictive security list."
  value       = module.restricted_subnet.security_list_name
}

output "admin_source_cidr" {
  description = "The only CIDR allowed to reach the admin port."
  value       = module.restricted_subnet.admin_source_cidr
}

output "subnet_prohibits_public_ip" {
  description = "Whether the subnet refuses public IPs."
  value       = module.restricted_subnet.subnet_prohibits_public_ip
}
