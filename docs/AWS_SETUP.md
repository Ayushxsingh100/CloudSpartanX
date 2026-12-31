# Read-only AWS setup

> **Important:** The `--aws` mode has **never been run against a real AWS account**. It has only been tested against simulated AWS (`moto`) with dummy credentials.

CloudSpartanX only reads AWS metadata using a fixed allowlist of read-only operations enforced by a `before-call` handler in the client session. Any operation not on the list is refused before it leaves your machine. The only other calls allowed are those the AWS login itself needs for role and SSO profiles.

## Minimal read-only IAM policy

Attach this policy to the IAM role or user you use for scanning:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudSpartanXReadOnly",
      "Effect": "Allow",
      "Action": [
        "autoscaling:DescribeAutoScalingGroups",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:ListTags",
        "cloudwatch:DescribeAlarms",
        "cloudwatch:ListTagsForResource",
        "ec2:DescribeAddresses",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeInstances",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNatGateways",
        "ec2:DescribeRegions",
        "ec2:DescribeRouteTables",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeVolumes",
        "ec2:DescribeVpcs",
        "ecs:DescribeClusters",
        "ecs:DescribeServices",
        "ecs:DescribeTaskDefinition",
        "ecs:ListClusters",
        "ecs:ListServices",
        "ecs:ListTaskDefinitions",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTags",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "iam:GetGroupPolicy",
        "iam:GetInstanceProfile",
        "iam:GetPolicyVersion",
        "iam:GetRolePolicy",
        "iam:GetUserPolicy",
        "iam:ListAttachedRolePolicies",
        "iam:ListGroupPolicies",
        "iam:ListGroups",
        "iam:ListInstanceProfiles",
        "iam:ListPolicies",
        "iam:ListRolePolicies",
        "iam:ListRoleTags",
        "iam:ListRoles",
        "iam:ListUserPolicies",
        "iam:ListUsers",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "kms:ListKeys",
        "kms:ListResourceTags",
        "lambda:GetFunctionUrlConfig",
        "lambda:GetPolicy",
        "lambda:ListFunctions",
        "lambda:ListTags",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSubnetGroups",
        "s3:GetBucketLogging",
        "s3:GetBucketPolicy",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketTagging",
        "s3:GetEncryptionConfiguration",
        "s3:ListAllMyBuckets",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

## Optional: public disk copies

`scan` and `watch` also look for copies of your disks that every AWS account may use. This needs two read-only permissions that are not in the policy above or in the `connect template` role. Without them, only this one check says "Not checked"; everything else is unchanged.

```json
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": ["ec2:DescribeSnapshots", "ec2:DescribeSnapshotAttribute"], "Resource": "*" }]
}
```

## Optional: the real bill

`cloudspartanx money bill --use-cost-explorer` is the only command that needs one more permission. It is not in the policy above, and no scan uses it. AWS charges $0.01 for each request. Add it only if you want this command:

```json
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": "ce:GetCostAndUsage", "Resource": "*" }]
}
```

## Using a local AWS profile

Pass `--aws`, your profile, your region, and the path to your local Terraform state file (`--state` is required; CloudSpartanX only reads resource addresses, types, and IDs from it):

```bash
cloudspartanx scan \
  --code infra/envs/prod \
  --aws \
  --profile cloudspartanx-readonly \
  --region us-east-1 \
  --state infra/envs/prod/terraform.tfstate
```

For the second scan after deploying a fix:

```bash
cloudspartanx verify \
  --code infra/envs/prod \
  --sg module.sec.aws_security_group.app \
  --aws \
  --profile cloudspartanx-readonly \
  --region us-east-1 \
  --state infra/envs/prod/terraform.tfstate
```

Before scanning, CloudSpartanX prints only the **last 4 digits** of the account ID and the region. Account numbers inside ARNs are masked in the output and in the `--json` file. One scan covers one region, and S3 and IAM for the whole account.

## Example GitHub OIDC trust policy (one repository)

Only workflows on the `main` branch can use this role. Do not widen it to `repo:<ORG>/<REPO>:*`, because then every branch and pull request of the repository could use it.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:<ORG>/<REPO>:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

If permissions are missing for any service, CloudSpartanX reports that service as **Not checked** (never as clean), `scan` ends with exit code 2, and `verify` reports **NOT TRUSTED**.

## Reading a Terraform state file from S3 (scheduled workflow)

If you pass `state-s3: s3://<STATE_BUCKET>/<STATE_KEY>` to `actions/scan`, add a separate statement allowing `s3:GetObject` on **exactly that one state object**:

```json
{
  "Sid": "CloudSpartanXReadOneStateFile",
  "Effect": "Allow",
  "Action": ["s3:GetObject"],
  "Resource": "arn:aws:s3:::<STATE_BUCKET>/<STATE_KEY>"
}
```

The state file is downloaded to a temporary file on the runner and deleted as soon as the scan exits (including after an error). This has **never been run against a real AWS account**.
