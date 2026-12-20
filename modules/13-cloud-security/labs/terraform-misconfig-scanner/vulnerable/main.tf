# VULNERABLE Terraform. `plan.json` next to this file is what
# `terraform plan -out tfplan && terraform show -json tfplan > plan.json` produces for it
# (trimmed to the parts the scanner reads). You do not need Terraform installed for the lab.

resource "aws_s3_bucket" "exports" {
  bucket = "acme-customer-exports"
  tags   = { data = "customer-pii" }
}

# "We had to turn BPA off so partners could download the exports"
resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "exports" {
  bucket = aws_s3_bucket.exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicReadForPartners"
      Effect    = "Allow"
      Principal = "*"                       # <-- anyone on the internet
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::acme-customer-exports/*"
    }]
  })
}

resource "aws_iam_policy" "ci_deploy" {
  name = "ci-deploy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "DeployEverything", Effect = "Allow", Action = "*", Resource = "*" }]   # <-- admin
  })
}

resource "aws_iam_role" "ci_deploy" {
  name = "ci-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" } }  # <-- any repo, any branch, no aud
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ci_deploy" {
  role       = aws_iam_role.ci_deploy.name
  policy_arn = aws_iam_policy.ci_deploy.arn
}

resource "aws_instance" "web" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.micro"
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional"   # <-- IMDSv1 allowed
    http_put_response_hop_limit = 2
  }
}

resource "aws_security_group" "web" {
  name = "web"
  ingress { from_port = 443, to_port = 443, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"], description = "https" }
  ingress { from_port = 22,  to_port = 22,  protocol = "tcp", cidr_blocks = ["0.0.0.0/0"], description = "ssh" }  # <-- SSH from internet
}
