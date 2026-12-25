# Starter range. Deliberately minimal: extend it per the capstone spec.
# Apply ONLY in a dedicated sandbox account. Review every resource before `terraform apply`.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { project = "attack-detect-range", owner = var.owner, ttl = "delete-me" }
  }
}

data "aws_caller_identity" "me" {}

# ---- Logging pipeline: the thing your detections depend on -------------------------
resource "aws_s3_bucket" "trail" {
  bucket        = "${var.name_prefix}-trail-${data.aws_caller_identity.me.account_id}"
  force_destroy = true # lab only: lets `terraform destroy` remove logs
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "trail_bucket" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
  statement {
    sid       = "AWSCloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = data.aws_iam_policy_document.trail_bucket.json
}

resource "aws_cloudtrail" "range" {
  name                          = "${var.name_prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.trail]
  # Milestone 1: add a CloudWatch Logs destination or an Athena table so detections can query
  # within minutes. Later, add data events for the victim bucket (S3 GetObject).
}

# ---- Deliberately weak spots (attack surface for your techniques) --------------------
# A user with too much power: the classic starting point is a long-lived access key for it.
# No key is created here (it would land in Terraform state); add an aws_iam_access_key or
# create one by hand to have a "leaked key" to start the chain.
resource "aws_iam_user" "leaky_ci" {
  name = "${var.name_prefix}-leaky-ci"
}

resource "aws_iam_user_policy" "leaky_ci" {
  name = "too-broad"
  user = aws_iam_user.leaky_ci.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:CreateAccessKey", "iam:AttachUserPolicy", "s3:*", "cloudtrail:StopLogging", "ec2:Describe*"]
      Resource = "*"
    }]
  })
}

# A "victim" bucket with fake sensitive data (canary objects you can watch for).
resource "aws_s3_bucket" "victim" {
  bucket        = "${var.name_prefix}-victim-${data.aws_caller_identity.me.account_id}"
  force_destroy = true
}

resource "aws_s3_object" "canary" {
  bucket  = aws_s3_bucket.victim.id
  key     = "exports/customers-2026.csv"
  content = "id,email\n1,canary-${var.name_prefix}@example.invalid\n"
}
