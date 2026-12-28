terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
provider "aws" {
  region = "ap-south-1"
  default_tags {
    tags = { Project = "CloudWatchtower" }
  }
}
variable "bucket" {
  type = string
}
variable "days" {
  type    = number
  default = 30
  validation {
    condition     = var.days >= 7 && floor(var.days) == var.days
    error_message = "Choose at least seven whole days."
  }
}
data "aws_caller_identity" "self" {}
locals {
  account = data.aws_caller_identity.self.account_id
  trail   = "arn:aws:cloudtrail:ap-south-1:${local.account}:trail/tower-management"
  bucket  = aws_s3_bucket.logs.arn
  prefix  = "AWSLogs/${local.account}/"
}
resource "aws_s3_bucket" "logs" {
  bucket        = var.bucket
  force_destroy = false
}
resource "aws_s3_bucket_public_access_block" "private" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "sse" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "expiry" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = var.days
    }
  }
}
resource "aws_s3_bucket_policy" "delivery" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Deny", Principal = "*", Action = "s3:*"
        Resource = [local.bucket, "${local.bucket}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }
        Action = "s3:GetBucketAcl", Resource = local.bucket
        Condition = { StringEquals = { "aws:SourceArn" = local.trail } }
      },
      {
        Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }
        Action = "s3:PutObject", Resource = "${local.bucket}/${local.prefix}*"
        Condition = { StringEquals = { "aws:SourceArn" = local.trail, "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}
resource "aws_cloudtrail" "management" {
  name                          = "tower-management"
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_multi_region_trail         = false
  include_global_service_events = false
  enable_log_file_validation    = true
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }
  depends_on = [aws_s3_bucket_policy.delivery, aws_s3_bucket_public_access_block.private, aws_s3_bucket_server_side_encryption_configuration.sse]
}
resource "aws_iam_policy" "reader" {
  name = "tower-cloudtrail-read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:GetBucketLocation", Resource = local.bucket },
      { Effect = "Allow", Action = "s3:ListBucket", Resource = local.bucket, Condition = { StringLike = { "s3:prefix" = "${local.prefix}*" } } },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${local.bucket}/${local.prefix}CloudTrail/ap-south-1/*" }
    ]
  })
}
