#!/bin/bash
set -e

REGION="eu-west-1"
TRAIL_NAME="eks-ids-threat-mitigation-trail"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
BUCKET_NAME="eks-ids-tm-cloudtrail-${ACCOUNT_ID}"

echo "Account ID: ${ACCOUNT_ID}"
echo "Bucket name: ${BUCKET_NAME}"

# 1. Create the S3 bucket for CloudTrail log delivery
aws s3api create-bucket \
  --bucket "${BUCKET_NAME}" \
  --region "${REGION}" \
  --create-bucket-configuration LocationConstraint="${REGION}"

# 2. Block public access (research/security hygiene - this bucket should never be public)
aws s3api put-public-access-block \
  --bucket "${BUCKET_NAME}" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# 3. Apply the bucket policy CloudTrail needs to write logs
cat > /tmp/cloudtrail-bucket-policy.json << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AWSCloudTrailAclCheck",
      "Effect": "Allow",
      "Principal": {"Service": "cloudtrail.amazonaws.com"},
      "Action": "s3:GetBucketAcl",
      "Resource": "arn:aws:s3:::${BUCKET_NAME}"
    },
    {
      "Sid": "AWSCloudTrailWrite",
      "Effect": "Allow",
      "Principal": {"Service": "cloudtrail.amazonaws.com"},
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::${BUCKET_NAME}/AWSLogs/${ACCOUNT_ID}/*",
      "Condition": {
        "StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}
      }
    }
  ]
}
EOF

aws s3api put-bucket-policy \
  --bucket "${BUCKET_NAME}" \
  --policy file:///tmp/cloudtrail-bucket-policy.json

# 4. Create the trail - single-region (eu-west-1), but still captures global
#    service events (IAM, etc.) via --include-global-service-events
aws cloudtrail create-trail \
  --name "${TRAIL_NAME}" \
  --s3-bucket-name "${BUCKET_NAME}" \
  --region "${REGION}" \
  --include-global-service-events \
  --is-multi-region-trail false \
  --enable-log-file-validation

# 5. Start logging
aws cloudtrail start-logging --name "${TRAIL_NAME}" --region "${REGION}"

# 6. Verify
echo "---"
echo "Verifying trail status:"
aws cloudtrail get-trail-status --name "${TRAIL_NAME}" --region "${REGION}" --query "{IsLogging:IsLogging, LatestDeliveryTime:LatestDeliveryTime}"
