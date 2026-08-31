# Phase 3 Cardinality Report

Data inspection only — no encoding decisions or graph-construction code. Source: `D:\forensiq\phase2\normalized\` node JSONL files only (`ground_truth.jsonl` and `campaign-manifest.jsonl` not touched).

---

## IAM Principal

**File:** `nodes_iam_principal.jsonl`  
**Record count:** 156

**All fields present (union across records):** `access_key_ids`, `account_id`, `first_seen_utc`, `is_synthetic_target`, `last_seen_utc`, `name`, `node_id`, `principal_type`


**List-valued field `access_key_ids`** (handled separately, not a scalar categorical):

- Records with null/missing: 0
- Distribution of list length: {0: 34, 1: 94, 2: 26, 6: 1, 502: 1}
- Total distinct values across all records: 654


**Categorical/string fields analyzed:** `is_synthetic_target`, `principal_type`
**Excluded (ID/free-text/timestamp):** `account_id`, `first_seen_utc`, `last_seen_utc`, `name`, `node_id`


### `is_synthetic_target`

- Distinct values: 1
- Null/missing: 0 / 156

| Value | Count |
|---|---|
| `False` | 156 |

### `principal_type`

- Distinct values: 2
- Null/missing: 0 / 156

| Value | Count |
|---|---|
| `AssumedRole` | 121 |
| `IAMUser` | 35 |

**No fields exceeded the 50-distinct-value threshold in IAM Principal.**


---

## Session

**File:** `nodes_session.jsonl`  
**Record count:** 462

**All fields present (union across records):** `creation_time_utc`, `is_stolen_credential_session`, `last_used_time_utc`, `mfa_authenticated`, `node_id`, `principal_arn`, `session_type`, `source_ip`, `user_agent`


**Categorical/string fields analyzed:** `is_stolen_credential_session`, `mfa_authenticated`, `session_type`, `source_ip`, `user_agent`
**Excluded (ID/free-text/timestamp):** `creation_time_utc`, `last_used_time_utc`, `node_id`, `principal_arn`


### `is_stolen_credential_session`

- Distinct values: 1
- Null/missing: 0 / 462

| Value | Count |
|---|---|
| `False` | 462 |

### `mfa_authenticated`

- Distinct values: 1
- Null/missing: 0 / 462

| Value | Count |
|---|---|
| `False` | 462 |

### `session_type`

- Distinct values: 2
- Null/missing: 0 / 462

| Value | Count |
|---|---|
| `sts-assume-role` | 418 |
| `console` | 44 |

### `source_ip`

- Distinct values: 69
- Null/missing: 0 / 462
- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**

| Value | Count |
|---|---|
| `resource-explorer-2.amazonaws.com` | 293 |
| `223.178.80.193` | 20 |
| `49.249.59.182` | 12 |
| `3.6.119.53` | 6 |
| `104.28.157.144` | 5 |
| `13.205.58.174` | 2 |
| `13.207.66.252` | 2 |
| `3.109.147.129` | 2 |
| `3.7.208.79` | 2 |
| `13.206.42.29` | 2 |
| `104.28.157.141` | 2 |
| `13.204.235.206` | 2 |
| `13.200.173.90` | 2 |
| `3.6.204.220` | 2 |
| `13.126.168.75` | 2 |

### `user_agent`

- Distinct values: 48
- Null/missing: 0 / 462

| Value | Count |
|---|---|
| `resource-explorer-2.amazonaws.com` | 293 |
| `aws-sdk-go/1.55.5 (go1.25.11 X:nodwarf5; linux; amd64) am...` | 123 |
| `stratus-red-team_387b9790-81a7-446d-ad1b-eb987662f7c6` | 1 |
| `stratus-red-team_e90f3671-e9f5-45ff-9c94-8aef8e82fb5a` | 1 |
| `stratus-red-team_6da856f8-e798-4fdb-8f68-46b2aeaf16d1` | 1 |
| `stratus-red-team_6c8577d7-61ed-4300-80df-7822b196c172` | 1 |
| `stratus-red-team_6ef4dcfd-a08b-471c-a7bd-4013bd4d371f` | 1 |
| `stratus-red-team_636cc790-da51-49e7-9c70-73e2bae065ff` | 1 |
| `stratus-red-team_cb8802fc-5c93-4264-b5c6-8eb48d699735` | 1 |
| `stratus-red-team_a1e82bd5-6be1-4db5-8f11-d639f658fd9d` | 1 |
| `stratus-red-team_0e47d32a-ee0c-4f20-aa19-d129f1d28baa` | 1 |
| `stratus-red-team_f0b923f2-a5d1-4067-a416-507b2ab0e24f` | 1 |
| `stratus-red-team_06213f5f-e5b0-46bc-896f-8c614ee90ff1` | 1 |
| `stratus-red-team_d75625c6-ea43-4bbe-8bf5-a5bf285007be` | 1 |
| `stratus-red-team_c835447c-6518-4353-91dd-079c511a08cb` | 1 |

**High-cardinality fields (>50 distinct) in Session:** `source_ip`


---

## EC2 Instance

**File:** `nodes_ec2_instance.jsonl`  
**Record count:** 61

**All fields present (union across records):** `first_seen_utc`, `iam_instance_profile_arn`, `is_synthetic_target`, `last_seen_utc`, `node_id`, `region`, `subnet_id`, `vpc_id`


**Categorical/string fields analyzed:** `is_synthetic_target`, `region`
**Excluded (ID/free-text/timestamp):** `first_seen_utc`, `iam_instance_profile_arn`, `last_seen_utc`, `node_id`, `subnet_id`, `vpc_id`


### `is_synthetic_target`

- Distinct values: 1
- Null/missing: 0 / 61

| Value | Count |
|---|---|
| `False` | 61 |

### `region`

- Distinct values: 1
- Null/missing: 0 / 61

| Value | Count |
|---|---|
| `ap-south-1` | 61 |

**No fields exceeded the 50-distinct-value threshold in EC2 Instance.**


---

## S3 Bucket

**File:** `nodes_s3_bucket.jsonl`  
**Record count:** 15

**All fields present (union across records):** `first_seen_utc`, `is_synthetic_target`, `last_seen_utc`, `node_id`, `region`


**Categorical/string fields analyzed:** `is_synthetic_target`, `region`
**Excluded (ID/free-text/timestamp):** `first_seen_utc`, `last_seen_utc`, `node_id`


### `is_synthetic_target`

- Distinct values: 1
- Null/missing: 0 / 15

| Value | Count |
|---|---|
| `False` | 15 |

### `region`

- Distinct values: 2
- Null/missing: 0 / 15

| Value | Count |
|---|---|
| `ap-south-1` | 14 |
| `us-east-1` | 1 |

**No fields exceeded the 50-distinct-value threshold in S3 Bucket.**


---

## API Action

**File:** `nodes_api_action.jsonl`  
**Record count:** 32819

**All fields present (union across records):** `aws_region`, `error_code`, `error_message`, `event_category`, `event_name`, `event_source`, `event_time_utc`, `mitre_technique_id`, `node_id`, `raw_event_ref`, `read_only`, `source_ip`, `user_agent`


**Categorical/string fields analyzed:** `aws_region`, `error_code`, `error_message`, `event_category`, `event_name`, `event_source`, `mitre_technique_id`, `read_only`, `source_ip`, `user_agent`
**Excluded (ID/free-text/timestamp):** `event_time_utc`, `node_id`, `raw_event_ref`


### `aws_region`

- Distinct values: 2
- Null/missing: 0 / 32819

| Value | Count |
|---|---|
| `ap-south-1` | 19683 |
| `us-east-1` | 13136 |

### `error_code`

- Distinct values: 24
- Null/missing: 30488 / 32819

| Value | Count |
|---|---|
| `NoSuchKey` | 714 |
| `Client.UnsupportedOperation` | 260 |
| `Client.InvalidParameterValue` | 256 |
| `Client.InvalidRouteTableID.NotFound` | 256 |
| `AccessDenied` | 165 |
| `NoSuchEntityException` | 117 |
| `ResourceNotFoundException` | 77 |
| `Client.InvalidVpcID.NotFound` | 67 |
| `Client.InvalidAssociationID.NotFound` | 63 |
| `Client.InvalidAttachmentID.NotFound` | 61 |
| `InvocationDoesNotExist` | 48 |
| `NoSuchBucketPolicy` | 28 |
| `NoSuchCORSConfiguration` | 28 |
| `NoSuchWebsiteConfiguration` | 28 |
| `NoSuchLifecycleConfiguration` | 28 |

### `error_message`

- Distinct values: 621
- Null/missing: 30526 / 32819
- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**

| Value | Count |
|---|---|
| `The specified key does not exist.` | 714 |
| `The functionality you requested is not available in this ...` | 260 |
| `Value (stratus-red-team-ec2-enumerate-instance) for param...` | 140 |
| `Value (stratus-red-team-ec2-steal-credentials-instance) f...` | 116 |
| `The role with name stratus-red-team-ec2-steal-credentials...` | 40 |
| `The role with name stratus-red-team-ec2-enumerate-role ca...` | 37 |
| `The bucket policy does not exist` | 28 |
| `The CORS configuration does not exist` | 28 |
| `The specified bucket does not have a website configuration` | 28 |
| `The lifecycle configuration does not exist` | 28 |
| `The replication configuration was not found` | 28 |
| `Object Lock configuration does not exist for this bucket` | 28 |
| `The TagSet does not exist` | 28 |
| `Request limit exceeded.` | 15 |
| `The bucket you tried to delete is not empty. You must del...` | 14 |

### `event_category`

- Distinct values: 2
- Null/missing: 0 / 32819

| Value | Count |
|---|---|
| `Management` | 20387 |
| `Data` | 12432 |

### `event_name`

- Distinct values: 223
- Null/missing: 0 / 32819
- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**

| Value | Count |
|---|---|
| `GetObject` | 4856 |
| `PutObject` | 4550 |
| `DescribeInstanceInformation` | 2595 |
| `DescribeRouteTables` | 2313 |
| `DescribeNatGateways` | 1469 |
| `HeadObject` | 1428 |
| `GetBucketAcl` | 916 |
| `DeleteObject` | 728 |
| `GetObjectTagging` | 715 |
| `GetUser` | 674 |
| `DescribeInstances` | 598 |
| `DescribeInstanceAttribute` | 484 |
| `DescribeNetworkInterfaces` | 451 |
| `GetRole` | 437 |
| `AssumeRole` | 428 |

### `event_source`

- Distinct values: 73
- Null/missing: 0 / 32819
- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**

| Value | Count |
|---|---|
| `s3.amazonaws.com` | 13916 |
| `ec2.amazonaws.com` | 11104 |
| `iam.amazonaws.com` | 3567 |
| `ssm.amazonaws.com` | 3285 |
| `sts.amazonaws.com` | 568 |
| `cloudcontrolapi.amazonaws.com` | 210 |
| `signin.amazonaws.com` | 44 |
| `glue.amazonaws.com` | 10 |
| `eks.amazonaws.com` | 7 |
| `ecs.amazonaws.com` | 6 |
| `kendra.amazonaws.com` | 6 |
| `bedrock.amazonaws.com` | 5 |
| `rds.amazonaws.com` | 5 |
| `apprunner.amazonaws.com` | 3 |
| `redshift.amazonaws.com` | 3 |

### `mitre_technique_id`

- Distinct values: 0
- Null/missing: 32819 / 32819

| Value | Count |
|---|---|

### `read_only`

- Distinct values: 2
- Null/missing: 0 / 32819

| Value | Count |
|---|---|
| `True` | 23541 |
| `False` | 9278 |

### `source_ip`

- Distinct values: 76
- Null/missing: 0 / 32819
- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**

| Value | Count |
|---|---|
| `223.178.80.193` | 15985 |
| `cloudtrail.amazonaws.com` | 4710 |
| `49.249.59.182` | 3162 |
| `104.28.157.144` | 2302 |
| `resource-explorer-2.amazonaws.com` | 1141 |
| `104.28.157.141` | 1039 |
| `104.28.164.45` | 834 |
| `104.28.164.48` | 784 |
| `104.28.164.28` | 731 |
| `104.28.155.32` | 562 |
| `104.28.161.224` | 374 |
| `ec2.amazonaws.com` | 322 |
| `104.28.161.233` | 123 |
| `3.6.119.53` | 102 |
| `104.28.163.47` | 71 |

### `user_agent`

- Distinct values: 902
- Null/missing: 0 / 32819
- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**

| Value | Count |
|---|---|
| `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terr...` | 5917 |
| `cloudtrail.amazonaws.com` | 4710 |
| `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 ...` | 2302 |
| `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 ...` | 1171 |
| `resource-explorer-2.amazonaws.com` | 1141 |
| `stratus-red-team_9de78690-bc45-4df9-8c84-cd502a13c730` | 1125 |
| `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.ter...` | 1064 |
| `stratus-red-team_7c7943d7-da80-4736-91e1-9b4c42c92c9c` | 1008 |
| `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 ...` | 620 |
| `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terr...` | 520 |
| `aws-sdk-go/1.55.5 (go1.25.11 X:nodwarf5; linux; amd64) am...` | 442 |
| `ec2.amazonaws.com` | 322 |
| `stratus-red-team_36498aad-73ea-4d03-ae03-111cb202d752` | 265 |
| `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terr...` | 238 |
| `stratus-red-team_283b2283-03af-4c86-b14b-2b4698ad5131` | 128 |

**High-cardinality fields (>50 distinct) in API Action:** `error_message`, `event_name`, `event_source`, `source_ip`, `user_agent`


---

## API Action deep-dive: `event_name` and `event_source`

### `event_name`

- Distinct values: 223
- Null/missing/empty: 0 / 32819

| Value | Count |
|---|---|
| `GetObject` | 4856 |
| `PutObject` | 4550 |
| `DescribeInstanceInformation` | 2595 |
| `DescribeRouteTables` | 2313 |
| `DescribeNatGateways` | 1469 |
| `HeadObject` | 1428 |
| `GetBucketAcl` | 916 |
| `DeleteObject` | 728 |
| `GetObjectTagging` | 715 |
| `GetUser` | 674 |
| `DescribeInstances` | 598 |
| `DescribeInstanceAttribute` | 484 |
| `DescribeNetworkInterfaces` | 451 |
| `GetRole` | 437 |
| `AssumeRole` | 428 |

### `event_source`

- Distinct values: 73
- Null/missing/empty: 0 / 32819

| Value | Count |
|---|---|
| `s3.amazonaws.com` | 13916 |
| `ec2.amazonaws.com` | 11104 |
| `iam.amazonaws.com` | 3567 |
| `ssm.amazonaws.com` | 3285 |
| `sts.amazonaws.com` | 568 |
| `cloudcontrolapi.amazonaws.com` | 210 |
| `signin.amazonaws.com` | 44 |
| `glue.amazonaws.com` | 10 |
| `eks.amazonaws.com` | 7 |
| `ecs.amazonaws.com` | 6 |
| `kendra.amazonaws.com` | 6 |
| `bedrock.amazonaws.com` | 5 |
| `rds.amazonaws.com` | 5 |
| `apprunner.amazonaws.com` | 3 |
| `redshift.amazonaws.com` | 3 |
