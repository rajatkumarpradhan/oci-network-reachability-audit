variable "compartment_id" {
  description = "Compartment that owns the VCN and its subnet."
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

  validation {
    condition     = can(cidrhost(var.vcn_cidr, 0))
    error_message = "vcn_cidr must be a valid CIDR block."
  }
}

variable "vcn_name" {
  description = "Display name of the VCN."
  type        = string
  default     = "app-vcn"
}

variable "subnet_cidr" {
  description = "CIDR block of the private subnet."
  type        = string
  default     = "10.20.1.0/24"

  validation {
    condition     = can(cidrhost(var.subnet_cidr, 0))
    error_message = "subnet_cidr must be a valid CIDR block."
  }
}

variable "subnet_name" {
  description = "Display name of the private subnet."
  type        = string
  default     = "private-app"
}

variable "admin_source_cidr" {
  description = "The only CIDR allowed to reach the admin port. Must be an RFC1918 range."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition = (
      can(cidrhost(var.admin_source_cidr, 0)) &&
      (startswith(var.admin_source_cidr, "10.") || startswith(var.admin_source_cidr, "192.168.") || can(regex("^172\\.(1[6-9]|2[0-9]|3[01])\\.", var.admin_source_cidr)))
    )
    error_message = "admin_source_cidr must be an RFC1918 range; the module refuses to open an admin port to the internet."
  }
}

variable "admin_port" {
  description = "Administrative port opened only to admin_source_cidr."
  type        = number
  default     = 22

  validation {
    condition     = var.admin_port >= 1 && var.admin_port <= 65535
    error_message = "admin_port must be between 1 and 65535."
  }
}

variable "app_port" {
  description = "Application port opened to the whole VCN, never to the internet."
  type        = number
  default     = 8080

  validation {
    condition     = var.app_port >= 1 && var.app_port <= 65535
    error_message = "app_port must be between 1 and 65535."
  }
}

variable "freeform_tags" {
  description = "Free-form tags applied to every resource."
  type        = map(string)
  default     = {}
}
