# Negative scan fixture only. Never apply.
resource "aws_s3_bucket_public_access_block" "sentinel_negative" {
  bucket = "invalid_test_fixture"
  block_public_acls = false
  ignore_public_acls = true
  block_public_policy = true
  restrict_public_buckets = true
}
