variable "tenancy_ocid" {
  description = "Tenancy OCID used to authenticate the provider."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be an OCI tenancy OCID."
  }
}

variable "region" {
  description = "Region the VCN lives in."
  type        = string
  default     = "ap-mumbai-1"
}

variable "compartment_id" {
  description = "Compartment that owns the VCN."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.compartment\\.", var.compartment_id))
    error_message = "compartment_id must be a compartment OCID."
  }
}

variable "vcn_cidr" {
  description = "CIDR block of the VCN."
  type        = string
  default     = "10.20.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR block of the private subnet."
  type        = string
  default     = "10.20.1.0/24"
}

variable "admin_source_cidr" {
  description = "The only CIDR allowed to reach the admin port. Must be RFC1918."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition = (
      can(cidrhost(var.admin_source_cidr, 0)) &&
      (startswith(var.admin_source_cidr, "10.") || startswith(var.admin_source_cidr, "192.168.") || can(regex("^172\\.(1[6-9]|2[0-9]|3[01])\\.", var.admin_source_cidr)))
    )
    error_message = "admin_source_cidr must be an RFC1918 range."
  }
}

variable "admin_port" {
  description = "Administrative port."
  type        = number
  default     = 22

  validation {
    condition     = var.admin_port >= 1 && var.admin_port <= 65535
    error_message = "admin_port must be between 1 and 65535."
  }
}

variable "app_port" {
  description = "Application port."
  type        = number
  default     = 8080

  validation {
    condition     = var.app_port >= 1 && var.app_port <= 65535
    error_message = "app_port must be between 1 and 65535."
  }
}
