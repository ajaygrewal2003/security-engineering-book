variable "region" {
  type    = string
  default = "us-east-1"
}

variable "owner" {
  type        = string
  description = "Your handle, used in tags"
}

variable "name_prefix" {
  type    = string
  default = "adr"
}
