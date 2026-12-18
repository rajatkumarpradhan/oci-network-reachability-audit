module "restricted_subnet" {
  source = "../../modules/restricted_subnet"

  compartment_id    = var.compartment_id
  vcn_cidr          = var.vcn_cidr
  subnet_cidr       = var.subnet_cidr
  admin_source_cidr = var.admin_source_cidr
  admin_port        = var.admin_port
  app_port          = var.app_port
}
