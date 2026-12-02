# aws-event-pipeline

An event-driven ingestion pipeline on AWS, built in Terraform with least privilege on every
hop, deployed for real, tested with real uploads, and scanned with open-source
[Prowler](https://github.com/prowler-cloud/prowler).

```
EC2 (private subnet, SSM only) ─PutObject─► S3 (uploads/) ──ObjectCreated──► SQS ──event source mapping──► Lambda (Python 3.12) ──► DynamoDB
                                  │ 3 failures                       │
                                  ▼                                  └── CloudWatch Logs (KMS, 365 days), X-Ray
                                 DLQ (14 days)
```

Whenever a file lands under `uploads/`, the pipeline records it (key, version, size,
content type, ETag, time) in DynamoDB exactly once per object version.

## The problem

Teams that accept uploads (reports, exports, partner files) need an inventory of what
arrived, written reliably even when files arrive in bursts or a downstream call fails, and
without giving any component more access than it needs. The common shortcut is a Lambda
triggered straight from S3 with a broad IAM policy: if it fails, the event is lost, and
if it's compromised, it can touch everything.

This design puts SQS between S3 and Lambda (buffering, retries, a dead-letter queue),
reports failures per message, and scopes every permission to one resource.

## Security design

| Control                                                                                                                                                                      | Where                                                               | Why                                                                                                           |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Only this bucket, in this account, can send to the queue                                                                                                                     | SQS queue policy with `aws:SourceArn` + `aws:SourceAccount`         | Stops other buckets or accounts from injecting events (confused deputy)                                       |
| Lambda role: `sqs:ReceiveMessage/DeleteMessage` on one queue, `s3:GetObject` on `uploads/*` only, `dynamodb:PutItem` on one table, logs on one log group, decrypt on one key | IAM role policy                                                     | No wildcard resources except X-Ray, which has no resource-level permissions                                   |
| Trust policy restricted with `aws:SourceAccount`                                                                                                                             | IAM role                                                            | Only Lambda in this account can assume the role                                                               |
| Customer-managed KMS key with rotation                                                                                                                                       | S3 (SSE-KMS + bucket key), Lambda environment, CloudWatch log group | Key use is logged and revocable; the logs grant is limited to this function's log group by encryption context |
| TLS-only buckets (deny `aws:SecureTransport=false`, deny TLS < 1.2)                                                                                                          | Bucket policies                                                     | No plaintext access                                                                                           |
| Block Public Access on, ACLs disabled                                                                                                                                        | Both buckets                                                        | No accidental public objects                                                                                  |
| Server access logging, 90-day expiry                                                                                                                                         | Upload bucket → log bucket                                          | Who read or wrote which object                                                                                |
| Handler accepts only `ObjectCreated` events for the configured bucket and `uploads/` prefix, and refuses `.`/`..` key segments                                               | `lambda/handler.py`                                                 | Defense in depth if a policy is ever loosened (see below)                                                     |
| Idempotent writes (`attribute_not_exists` on key + version)                                                                                                                  | DynamoDB                                                            | SQS is at-least-once; redeliveries don't duplicate                                                            |
| Per-message failure reporting (`ReportBatchItemFailures`), `maxReceiveCount=3` → DLQ                                                                                         | Event source mapping + redrive policy                               | One bad message is retried and quarantined without blocking the batch                                         |
| Trigger concurrency capped at 2                                                                                                                                              | `scaling_config.maximum_concurrency`                                | Bounds cost and blast radius                                                                                  |

### A bug the tests caught

An early version checked only `key.startswith("uploads/")`. The test for the key
`uploads%2F..%2Fprivate/x` failed: after URL-decoding it becomes `uploads/../private/x`,
which passes a prefix check. S3 stores keys literally, but some HTTP clients and SDKs
collapse dot segments, so a fetch could resolve outside `uploads/`. The handler now refuses
`.` and `..` segments. In the live test, S3 stored `uploads/../private/x.csv` literally
and the Lambda logged `"rejected": "dot segment in key"` without indexing it.

## Live verification (us-east-1, 2026-12-01)

| Test                                                 | Result                                                     |
| ---------------------------------------------------- | ---------------------------------------------------------- |
| Upload `uploads/q4 report.csv` twice                 | 2 DynamoDB items, one per S3 version, `text/csv`, 15 bytes |
| Upload `private/not-indexed.csv`                     | Never reached the queue (prefix filter)                    |
| Upload `uploads/../private/x.csv`                    | Rejected by the handler, not indexed                       |
| Upload after enabling SSE-KMS                        | Object `aws:kms`-encrypted; indexed normally               |
| Dead-letter queue                                    | 0 messages                                                 |
| `terraform plan -detailed-exitcode` after each apply | 0 (code matches AWS)                                       |

The lab was destroyed afterwards (47 resources including the EC2 producer); KMS keys are in their 7-day deletion window.

## EC2 producer (private, SSH-free)

`ec2.tf` adds an Amazon Linux 2023 `t3.micro` that uploads a boot report into `uploads/ec2/`,
exercising the whole pipeline from compute to index:

| Control | How |
|---|---|
| No internet at all | Private subnet whose route table has no `0.0.0.0/0` route; no NAT gateway, no public IP |
| No SSH, no key pair | Managed only through AWS Systems Manager via `ssm`, `ssmmessages` and `ec2messages` interface endpoints |
| S3 reachable only for this bucket | S3 gateway endpoint whose policy allows only `s3:PutObject` on this bucket's `uploads/*` |
| IMDSv2 only, hop limit 1 | `http_tokens = "required"`: credentials can't be stolen through an SSRF that only does simple GETs |
| Least-privilege role | `AmazonSSMManagedInstanceCore` + `s3:PutObject` on `uploads/*` + `kms:GenerateDataKey` on the pipeline key |
| Encrypted root volume | gp3, encrypted with the pipeline's KMS key |
| Locked default security group | `aws_default_security_group` with no rules |

**Live checks (2026-12-01), run on the instance through Systems Manager, with no SSH:**

| Check | Result |
|---|---|
| IMDSv1 request (`curl http://169.254.169.254/latest/meta-data/instance-id`) | `401` (refused) |
| Outbound internet (`curl https://example.com`) | blocked |
| Boot report upload | Indexed in DynamoDB as `uploads/ec2/boot-report-<instance>.csv`, `text/csv` |
| Systems Manager | `Online` |

**A bug found during the live test:** the first instance uploaded its report before the bucket
notification existed (Terraform created them in parallel), so no event was generated. The instance
now `depends_on` the notification and the Lambda trigger.

Prowler on EC2/VPC/SSM (report: [`reports/prowler-aws-with-ec2.html`](reports/prowler-aws-with-ec2.html)):
**54 pass, 3 fail**. The fails are no VPC flow logs (add a flow log to the log bucket), and a single
subnet in a single AZ (a deliberate one-instance lab; production would spread private subnets across AZs).

## Prowler scan

```bash
prowler aws --region us-east-1 --service s3 sqs awslambda dynamodb iam cloudwatch kms \
  --output-formats csv html json-ocsf --output-directory reports/raw
python3 scripts/redact_report.py reports/raw/prowler-aws.html reports/prowler-aws-final.html
```

Reports (account IDs, key IDs and the random name suffix redacted):
[`reports/prowler-aws-final.html`](reports/prowler-aws-final.html),
[`reports/prowler-aws-before.html`](reports/prowler-aws-before.html),
[`reports/prowler-aws-final.csv`](reports/prowler-aws-final.csv).

| Lab resources                                                      | Checks | Pass   | Fail |
| ------------------------------------------------------------------ | ------ | ------ | ---- |
| First scan                                                         | 47     | 33     | 14   |
| After adding the KMS key, 365-day log retention, S3 access logging | 69     | **54** | 15   |

- **Fixed (5):** Lambda environment encrypted with a CMK, log group KMS-encrypted, log retention ≥ 365 days, upload bucket SSE-KMS, upload bucket server access logging.
- **New:** the KMS key passes all 5 of its checks (rotation, not public, single-region, in use, protected from accidental deletion). The access-log bucket added 6 checks that fail by design (below).

### What still fails, and why

| Finding                                                    | Why it stays                                                                                                                       | What production would do                                                            |
| ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| Lambda not in a VPC                                        | It reaches only AWS APIs; a VPC would need endpoints or NAT (~$7–32/month)                                                         | Put it in a VPC with S3/SQS/DynamoDB endpoints if it ever reaches private resources |
| Lambda "no dead-letter queue"                              | That check covers **asynchronous** invocations; this function is invoked by SQS, whose DLQ is configured                           | Not applicable                                                                      |
| Lambda invocations not in CloudTrail                       | Needs CloudTrail data events (paid per event)                                                                                      | Enable data events for production functions                                         |
| Log group data-protection policy                           | Paid per GB scanned                                                                                                                | Enable where logs might contain PII                                                 |
| DynamoDB deletion protection, backup plan                  | The lab must be destroyable; point-in-time recovery is on                                                                          | Turn on deletion protection; add an AWS Backup plan                                 |
| S3 MFA Delete, Object Lock, cross-region replication       | MFA Delete needs the root user and an MFA device; Object Lock would block teardown; replication doubles storage in a second region | Use for regulated or long-retention data                                            |
| Access-log bucket not SSE-KMS                              | AWS requires SSE-S3 on server-access-log target buckets                                                                            | Expected                                                                            |
| Access-log bucket without its own logging or notifications | Logging a log bucket creates a loop                                                                                                | Expected                                                                            |

**Account-level findings (not caused by the lab, 28):** these are about the AWS account
itself, not this project. Root user in use, no IAM password policy, no account-level S3
Block Public Access, and no CloudTrail-based CloudWatch alarms. The recommended fixes are an
IAM Identity Center admin user instead of root, account-level Block Public Access, and an
organization CloudTrail with the CIS metric filters.

## Run it yourself

```bash
aws login # or any credentials with admin on a sandbox account
eval "$(aws configure export-credentials --format env)"
terraform init && terraform apply
aws s3 cp report.csv "s3://$(terraform output -raw bucket)/uploads/report.csv"
aws dynamodb scan --table-name "$(terraform output -raw table)"
terraform destroy
```

Unit tests (no AWS needed): `python -m pytest -q` (11 tests with in-memory fakes for S3 and DynamoDB).

Cost: everything here is inside the AWS free tier except the KMS key (~$1/month, prorated
hourly) and pennies of storage and logs. A build–test–scan–destroy cycle cost under $0.10.

## Limitations

- The index stores metadata only; content scanning (malware, PII) would be a second consumer on the queue.
- No cross-account or multi-region setup.
- The deploy used the account root user. That's convenient for a sandbox, but it's flagged by Prowler (`iam_avoid_root_usage`) and shouldn't be used in production.

## License

MIT
