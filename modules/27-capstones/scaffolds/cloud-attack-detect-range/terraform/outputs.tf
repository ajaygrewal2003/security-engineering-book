output "trail_bucket" { value = aws_s3_bucket.trail.id }
output "victim_bucket" { value = aws_s3_bucket.victim.id }
output "leaky_user" { value = aws_iam_user.leaky_ci.name }
