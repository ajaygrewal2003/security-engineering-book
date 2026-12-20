# attacks/

Start with these Stratus Red Team techniques (IDs as published by the project; check
`stratus list --platform aws` for the current list):

| Stratus technique | ATT&CK tactic | Your detection |
|---|---|---|
| `aws.defense-evasion.cloudtrail-stop` | Defense evasion | `detections/sigma/aws_cloudtrail_stop_logging.yml` |
| `aws.defense-evasion.cloudtrail-delete` | Defense evasion | DeleteTrail |
| `aws.persistence.iam-create-admin-user` | Persistence | CreateUser + AttachUserPolicy(AdministratorAccess) |
| `aws.persistence.iam-create-user-login-profile` | Persistence | CreateLoginProfile for an existing user |
| `aws.credential-access.ec2-get-password-data` | Credential access | GetPasswordData bursts |
| `aws.exfiltration.s3-backdoor-bucket-policy` | Exfiltration | PutBucketPolicy granting an external principal |
| `aws.discovery.ec2-enumerate-from-instance` | Discovery | Describe* bursts from an instance role |
| `aws.initial-access.console-login-without-mfa` | Initial access | ConsoleLogin with MFAUsed = No |

Also write **two custom techniques** that Stratus doesn't cover (e.g. "leaky_ci key used from a new ASN
to create a second access key, then read the canary object"), each as a script with `detonate` and
`cleanup` subcommands, plus a correlation marker (a unique user agent or session name) so the CI can
match each detonation to its alerts.
