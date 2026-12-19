# AWS: a key that fires when used

Plant an `aws_key` canary with store `aws_iam` and the runner provisions everything in your account:

1. an IAM user with an inline policy named `deny-all` that denies everything, so the key can do nothing (the policy
   name is how the runner recognises its own users; it refuses to touch any other);
2. an access key for it: that key pair is the canary value;
3. an EventBridge rule on CloudTrail events whose `userIdentity.accessKeyId` is that key, targeting an
   **API destination** that POSTs the event to `https://<holdfast>/api/v1/beacons/{token}`.

Any call with the key, even a denied one such as `sts:GetCallerIdentity`, reaches CloudTrail and fires the beacon.
CloudTrail must be on (a management-events trail) in the regions you care about; EventBridge sees CloudTrail
management events in the region they happen, and IAM/STS global events in us-east-1, so plant from a runner whose
`AWS_REGION` is us-east-1 or repeat the rule per region.

The rule, API destination, connection and EventBridge role are named `audit-forwarder-<user>`. Rotation creates a new
key, deletes the old one and keeps watching it for the grace window.

Deleting the placement removes the rule, targets, API destination, connection, role, access key, policy and user.

## Runner role permissions

Attach this to the runner's workload identity (IRSA or EKS Pod Identity). Narrow the `Resource`s to your account
and the user/role names your runner creates if your policy standards require it; scope `iam:PassRole` with an
`iam:PassedToService = events.amazonaws.com` condition.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CanaryUser",
      "Effect": "Allow",
      "Action": [
        "iam:CreateUser",
        "iam:TagUser",
        "iam:PutUserPolicy",
        "iam:DeleteUserPolicy",
        "iam:CreateAccessKey",
        "iam:ListAccessKeys",
        "iam:DeleteAccessKey",
        "iam:DeleteUser"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EventBridgeInvokeRole",
      "Effect": "Allow",
      "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:PassRole"],
      "Resource": "*"
    },
    {
      "Sid": "Beacon",
      "Effect": "Allow",
      "Action": [
        "events:CreateConnection",
        "events:DeleteConnection",
        "events:CreateApiDestination",
        "events:DeleteApiDestination",
        "events:PutRule",
        "events:DeleteRule",
        "events:PutTargets",
        "events:RemoveTargets"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ConnectionSecret",
      "Effect": "Allow",
      "Action": ["secretsmanager:CreateSecret", "secretsmanager:DeleteSecret", "secretsmanager:DescribeSecret", "secretsmanager:PutSecretValue"],
      "Resource": "arn:aws:secretsmanager:*:*:secret:events!connection/*"
    }
  ]
}
```

The last statement exists because `events:CreateConnection` stores the connection's auth parameters in a Secrets
Manager secret it creates on your behalf. The beacon URL carries its own token, so the connection uses an API-key
header with a placeholder value.
