variable "aws_region" {
  description = "AWS region where the disposable EKS cluster will be created."
  type        = string
  default     = "us-east-1"
}

variable "cluster_name" {
  description = "Name of the EKS cluster and its associated resources."
  type        = string
  default     = "fixora-test"
}

variable "kubernetes_version" {
  description = "EKS Kubernetes version. Check regional EKS support before changing this value."
  type        = string
  default     = "1.36"
}

variable "cluster_endpoint_public_access_cidrs" {
  description = "Optional list of IPv4 CIDRs allowed to reach the public Kubernetes API. Defaults to the Terraform runner's public IPv4 address with /32. 0.0.0.0/0 permits access attempts from any IPv4 address."
  type        = list(string)
  default     = null
  nullable    = true

  validation {
    condition = var.cluster_endpoint_public_access_cidrs == null || (
      length(var.cluster_endpoint_public_access_cidrs) > 0 && alltrue([
        for cidr in var.cluster_endpoint_public_access_cidrs : can(cidrnetmask(cidr))
      ])
    )
    error_message = "Set cluster_endpoint_public_access_cidrs to a non-empty list of valid IPv4 CIDRs."
  }
}

variable "availability_zones" {
  description = "Optional pair of availability zones for the VPC. Defaults to the first two available zones in the selected region."
  type        = list(string)
  default     = null
  nullable    = true

  validation {
    condition     = var.availability_zones == null || length(var.availability_zones) == 2
    error_message = "availability_zones must contain exactly two zones when set."
  }
}

variable "node_instance_type" {
  description = "EC2 instance type used by the EKS managed node group. t3.small is Free Tier eligible for accounts created on or after July 15, 2025."
  type        = string
  default     = "t3.small"
}

variable "node_desired_size" {
  description = "Desired number of managed worker nodes."
  type        = number
  default     = 2
}

variable "node_min_size" {
  description = "Minimum number of managed worker nodes."
  type        = number
  default     = 2
}

variable "node_max_size" {
  description = "Maximum number of managed worker nodes."
  type        = number
  default     = 2
}

variable "tags" {
  description = "Additional tags applied to resources managed by this configuration."
  type        = map(string)
  default     = {}
}
