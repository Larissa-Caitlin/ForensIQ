# Phase 3 Field Investigation: `user_agent` and `error_message`

Read-only inspection ahead of Phase 3 encoding decisions. Source file: `nodes_api_action.jsonl` (`D:\forensiq\phase2\normalized\nodes_api_action.jsonl`), confirmed as the exact API Action node file (verified against `D:\forensiq\phase2\normalize.py`'s `APIAction` dataclass and the Phase 2 summary's node-type table). Record count: 32819. `ground_truth.jsonl` and `campaign-manifest.jsonl` not touched. Investigation only — no encoding decisions or graph-construction code below.

---

## 1. `user_agent`

**Total distinct `user_agent` values: 902** (0 null/missing — every record has a value).

### 1a. Full distinct value list, sorted descending by frequency

| Count | Value |
|---|---|
| 5917 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) HashiCorp-terraform-exec/0.21.0` |
| 4710 | `cloudtrail.amazonaws.com` |
| 2302 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,Z cfg/retry-mode#legacy botocore/1.43.62]` |
| 1171 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,b cfg/retry-mode#legacy botocore/1.43.62]` |
| 1141 | `resource-explorer-2.amazonaws.com` |
| 1125 | `stratus-red-team_9de78690-bc45-4df9-8c84-cd502a13c730` |
| 1064 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) HashiCorp-terraform-exec/0.21.0]` |
| 1008 | `stratus-red-team_7c7943d7-da80-4736-91e1-9b4c42c92c9c` |
| 620 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,D,b cfg/retry-mode#legacy botocore/1.43.62]` |
| 520 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) HashiCorp-terraform-exec/0.21.0` |
| 442 | `aws-sdk-go/1.55.5 (go1.25.11 X:nodwarf5; linux; amd64) amazon-ssm-agent/3.3.4624.0` |
| 322 | `ec2.amazonaws.com` |
| 265 | `stratus-red-team_36498aad-73ea-4d03-ae03-111cb202d752` |
| 238 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 HashiCorp-terraform-exec/0.21.0` |
| 128 | `stratus-red-team_283b2283-03af-4c86-b14b-2b4698ad5131` |
| 125 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_ae535c7e-4e08-4ff9-bfca-caaae0b294dd HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_2a436d17-7f28-4056-b4f2-aa1727ee0711 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_3a330630-5557-4e71-9adf-1e9a89cacc02 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_588c673b-3568-404a-a142-3dd247ebbe55 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_60193c68-5e31-4aa9-b0a2-37f5050a684d HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_904b0e2c-8a3d-4e78-b384-21c9361d2102 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_a3232c57-f34e-4be5-a7f4-d2f2bb85a5bf HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_ba02f1c1-bdb8-48c2-962c-ae0669627b66 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_bd7e4f61-d50b-4ad2-aeb2-9c16e5a91935 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_c9ca75f5-6c0f-407e-ae97-05f59ced818d HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_d013cbc5-5e54-48fa-9d7b-4e3fb6f57bc7 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e4ac97f9-02ba-4218-a32c-cdb3e2a57b58 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e7a56b46-d0f5-4d22-9209-38f33145aba5 HashiCorp-terraform-exec/0.21.0]` |
| 124 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_efb3c4e6-14ee-4112-af9c-4128139a61f6 HashiCorp-terraform-exec/0.21.0]` |
| 120 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 HashiCorp-terraform-exec/0.21.0` |
| 105 | `[stratus-red-team_0a1b3eb4-8dd5-4435-b86f-1602058cdf18]` |
| 105 | `[stratus-red-team_11c3d052-a7d7-47ad-aa12-3ab848509333]` |
| 105 | `[stratus-red-team_1eaf575b-d511-48ce-8e23-06397c1132e8]` |
| 105 | `[stratus-red-team_50823c9e-e9aa-4a0a-bf6b-9d2a1704b81a]` |
| 105 | `[stratus-red-team_8a875c31-d2ee-4c19-a6e5-c8609ac9ee6e]` |
| 105 | `[stratus-red-team_94b4bf14-b473-459a-8c2b-448a3d0cfc37]` |
| 105 | `[stratus-red-team_a1ffce2c-4985-4ac4-bce3-9ec187d8a24e]` |
| 105 | `[stratus-red-team_b0f5aace-9997-4149-a6bb-a715cbe4a2b7]` |
| 105 | `[stratus-red-team_ba0c59d8-1eab-44e8-aa70-52f7344c350b]` |
| 105 | `[stratus-red-team_d337fc59-af9b-41af-a52a-d4cf4c424664]` |
| 105 | `[stratus-red-team_fd41ab65-affb-4961-a3bf-37e31dcd758c]` |
| 104 | `[stratus-red-team_93bf98b6-189f-454c-a0d0-98bd18a2ded4]` |
| 104 | `[stratus-red-team_b1aaf0b2-5dcc-40db-8fa4-0442474d62e6]` |
| 104 | `[stratus-red-team_fd9a4262-5ef9-4a9d-8c36-01924913652a]` |
| 102 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_c75bb3a5-0500-4aac-ad44-f66d5de289c6 HashiCorp-terraform-exec/0.21.0` |
| 100 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_16006a3e-d2a4-485a-82e1-50a664499c6d HashiCorp-terraform-exec/0.21.0` |
| 100 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_19d00bc1-9351-4cfa-a948-3d1d2f79f41f HashiCorp-terraform-exec/0.21.0` |
| 100 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_9bb4fa01-5dc6-4f95-9eb7-49477d7113af HashiCorp-terraform-exec/0.21.0` |
| 100 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_f85e4bb0-4cd7-4cd3-87a3-c892d650c2bd HashiCorp-terraform-exec/0.21.0` |
| 99 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_0dadd9e6-0aba-4dbd-ac82-52444f2ceb4d HashiCorp-terraform-exec/0.21.0` |
| 99 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_24fd134a-ff75-4b21-8454-82b349fb0314 HashiCorp-terraform-exec/0.21.0` |
| 99 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_31bbbccc-34d7-4477-b51c-2f3fc2178abb HashiCorp-terraform-exec/0.21.0` |
| 99 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_c3aea51f-5a0b-47c7-8f7d-44b3269cad8a HashiCorp-terraform-exec/0.21.0` |
| 99 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e26bc978-6230-43ad-be44-e9a7e664c9c0 HashiCorp-terraform-exec/0.21.0` |
| 99 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e6089782-e55e-41d7-b5ea-dc0549e10363 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_0ee4d8e9-8a0d-47f8-89a1-80a655fd9bf6 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_135ddfd8-a2ea-43b8-b3b2-188849a6df04 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_13f3765a-3355-4ddd-88ec-89461072f56f HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_1e1cc7d0-8688-439f-8c64-427e5ff3efa0 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_213fa33a-e301-4a63-bb95-e19fa8590b63 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_42cb69de-60bd-4c23-a517-5af0cae8f627 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_4cc2c212-666a-456c-83d3-3ea4a4126fe1 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_5ab83a00-8179-42fd-924f-2e01c0f4cf4b HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_63619dd6-00ee-47a2-9b2b-e59bba1a8a83 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_64ab3cd8-afa4-4fc5-b42d-b9bc82fe23e0 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_69345d2f-a33a-4975-b599-f285f7ac3fad HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_764bc535-8c73-4fa5-b305-786a465f99d1 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_7f11ca4e-37cb-4160-8f44-6fce371d5731 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_a0e455f4-9458-4ba0-ad08-a36b6afd3126 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_b25f00ce-9d3c-4d79-abf0-c7dd0756224f HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_d13d6c9a-3111-42fb-bf06-46003fe091e5 HashiCorp-terraform-exec/0.21.0` |
| 98 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_d7bf6f08-9372-45d9-92a3-22c7f88a04a1 HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_243db5c6-ed37-4d3c-9730-f8c58d23969a HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_27817b1c-2ebe-493d-b813-ec4208874c6e HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_7a41cd63-3d18-4148-8cdf-112d5d5a6d50 HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_7c60a523-45b8-43bb-ba87-0140b3a9dcf6 HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_aa6a0e68-1e55-466b-9be5-aef04ea29e3c HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_b2ccf214-83eb-4fb0-8717-5650a4eaa253 HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_c605f7c8-fa36-457f-ad36-19680e907daa HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_dc50dab4-d1d5-4286-b3de-4dd77c81a4f0 HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e1fceba6-ac4d-4633-a8e2-d7966fb9b3b4 HashiCorp-terraform-exec/0.21.0` |
| 97 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e71e7d88-09ec-47be-a0ab-4ff1df23ce1f HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_17f1bc5b-b704-478e-b2cb-740b0823514d HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_2df010ac-9b9c-4dff-b995-bf61ed0d023d HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_476a062b-65a9-4ca3-b808-30dc140ebcdb HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_7eb56b8a-cc90-4703-980c-20f60cf14bbb HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_8b4eb476-1501-4add-8bfe-46e8f8d78656 HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_9841554d-bee3-46c2-8cb9-440bf9f4760d HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_a2424fa2-00e1-4d2d-aa6d-2f71fff80254 HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_aadd4383-c9e2-487f-8bf1-ac9d8fcac64e HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_b7a49ad3-59a0-406a-9c55-833a6b46f7a3 HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_cb8e2036-9253-4c89-8983-32c5d1186f88 HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e8666868-4a7a-4178-9724-0be19211156a HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_eec612ef-2030-462b-ac01-fc46f4891c8a HashiCorp-terraform-exec/0.21.0` |
| 96 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_fb31c8e0-3114-4d7f-b646-497666e9400e HashiCorp-terraform-exec/0.21.0` |
| 95 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_08935a2f-563c-4fe5-af31-47dcc232b411 HashiCorp-terraform-exec/0.21.0` |
| 95 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_216ba731-154a-4327-a00a-044fcf493fc1 HashiCorp-terraform-exec/0.21.0` |
| 95 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_56143f5e-9ee0-41cd-9e7f-b6e1c3507c92 HashiCorp-terraform-exec/0.21.0` |
| 95 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_5f26e52b-75c5-4844-bb10-83ab6ed70ac4 HashiCorp-terraform-exec/0.21.0` |
| 95 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_c3472485-014e-4584-92b0-923089f88fe1 HashiCorp-terraform-exec/0.21.0` |
| 95 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_fbdf5968-5a08-41f6-a3ae-7da3566f29e4 HashiCorp-terraform-exec/0.21.0` |
| 94 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_24909598-cecc-470a-a000-60fd3b6a6f2c HashiCorp-terraform-exec/0.21.0` |
| 94 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_4c3da6a5-2a14-4be2-986b-c3992d21ae90 HashiCorp-terraform-exec/0.21.0` |
| 94 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_85c0b8da-bcb4-4425-8569-77723a2dffb5 HashiCorp-terraform-exec/0.21.0` |
| 71 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_fdec9321-07ef-41ee-a2fe-ebbafc765bda HashiCorp-terraform-exec/0.21.0` |
| 70 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_63dae7a5-43c3-4737-af37-723d4af39d94 HashiCorp-terraform-exec/0.21.0` |
| 68 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_6c7bcd2b-91e4-45c7-948a-77445e8be6ab HashiCorp-terraform-exec/0.21.0` |
| 68 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_f0795d6d-858a-4e13-9aab-088663705de1 HashiCorp-terraform-exec/0.21.0` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_2a436d17-7f28-4056-b4f2-aa1727ee0711 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_3a330630-5557-4e71-9adf-1e9a89cacc02 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_588c673b-3568-404a-a142-3dd247ebbe55 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_60193c68-5e31-4aa9-b0a2-37f5050a684d HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_904b0e2c-8a3d-4e78-b384-21c9361d2102 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_a3232c57-f34e-4be5-a7f4-d2f2bb85a5bf HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_ae535c7e-4e08-4ff9-bfca-caaae0b294dd HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_ba02f1c1-bdb8-48c2-962c-ae0669627b66 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_bd7e4f61-d50b-4ad2-aeb2-9c16e5a91935 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_c9ca75f5-6c0f-407e-ae97-05f59ced818d HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_d013cbc5-5e54-48fa-9d7b-4e3fb6f57bc7 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e4ac97f9-02ba-4218-a32c-cdb3e2a57b58 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_e7a56b46-d0f5-4d22-9209-38f33145aba5 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 51 | `[APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_efb3c4e6-14ee-4112-af9c-4128139a61f6 HashiCorp-terraform-exec/0.21.0 S3Manager]` |
| 27 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,D cfg/retry-mode#legacy botocore/1.43.62]` |
| 25 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,D,Z cfg/retry-mode#legacy botocore/1.43.62]` |
| 10 | `stratus-red-team_ae7a4880-9899-45cb-98a5-b274c3d81b48` |
| 10 | `stratus-red-team_f7f3432c-7177-45be-9be2-1d94c5c8fa4c` |
| 9 | `stratus-red-team_8d5e8fda-1673-4ff8-9c11-85506dfabadb` |
| 7 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_e26b89d0-7820-4505-8eae-ae40aa53a163 botocore/1.18.6` |
| 7 | `stratus-red-team_f67a0fbc-cf37-48ae-9d81-1a0061eaac9a` |
| 6 | `stratus-red-team_0065889b-0766-47f6-a26e-1505082b9693` |
| 6 | `stratus-red-team_01855577-b9a9-447a-a593-5135ba90587d` |
| 6 | `stratus-red-team_0bb163f2-1ddb-4a1d-b84d-ca674e919bc2` |
| 6 | `stratus-red-team_0d818121-ef2b-4c57-b4db-ffd4ea4da0d9` |
| 6 | `stratus-red-team_0d82d1e7-f2ac-4e88-af48-f9fcdf831406` |
| 6 | `stratus-red-team_0ed140c4-a3d9-4653-98d6-1c2af7c2ad2d` |
| 6 | `stratus-red-team_1183e58b-aa28-479f-a6eb-8d4dd601dbdd` |
| 6 | `stratus-red-team_13121950-cefa-45fa-8109-d683c03d5d30` |
| 6 | `stratus-red-team_134dcb91-52fc-4ecc-8e0f-286d794e6333` |
| 6 | `stratus-red-team_1d5f2401-295f-4f0e-8256-0ddc58cee042` |
| 6 | `stratus-red-team_1dc2b6df-b136-434a-bf92-1d6572324440` |
| 6 | `stratus-red-team_38222a82-bb40-4ef9-b5e4-57c2e8e0fde9` |
| 6 | `stratus-red-team_3927527d-e534-435d-b746-d93e5fc5345d` |
| 6 | `stratus-red-team_3bd1c30b-1d5e-4e95-a5f3-5ce96e8e2d5d` |
| 6 | `stratus-red-team_3c4f65ba-7be9-42e4-a554-5f9def433936` |
| 6 | `stratus-red-team_3f555a7f-447b-426d-9f3e-45a7eac5ac27` |
| 6 | `stratus-red-team_474070c6-e8ca-4af4-9bb7-2170876fb0e7` |
| 6 | `stratus-red-team_48b04563-2099-4acd-8211-915b48d6d043` |
| 6 | `stratus-red-team_4916b6a8-3a58-4537-83f4-28c1ef0c7986` |
| 6 | `stratus-red-team_4af32318-4626-48a1-a2ee-b0ea86a5d0fb` |
| 6 | `stratus-red-team_4eed0acb-592d-4b53-8070-ae47a980fa68` |
| 6 | `stratus-red-team_5a7fb1ec-4c07-4b0f-bc28-450ebddcc9f8` |
| 6 | `stratus-red-team_5aaa6e99-0e9d-45fe-9c28-5f70c72041f9` |
| 6 | `stratus-red-team_66393692-f3c1-49df-9b0f-57d3f51029fe` |
| 6 | `stratus-red-team_680e913f-ab57-489d-b19e-500941db5b0f` |
| 6 | `stratus-red-team_68ec3812-4c46-4f7c-8461-7fcbe6618535` |
| 6 | `stratus-red-team_6d91a006-9947-4a11-a99d-28e01796deef` |
| 6 | `stratus-red-team_6e01c36d-46cf-491d-abd6-de59411caa5b` |
| 6 | `stratus-red-team_70d216bf-b593-4061-a4f0-fa3005b8a818` |
| 6 | `stratus-red-team_759c25bb-4086-46ca-bade-236f1514e84c` |
| 6 | `stratus-red-team_7ef62dc9-10b0-433d-bcbf-16176cf65aa6` |
| 6 | `stratus-red-team_80b86c89-41d9-416b-8a56-5c4184425ec3` |
| 6 | `stratus-red-team_85429da1-3013-4a19-8490-68abb68f46db` |
| 6 | `stratus-red-team_865f6376-a9f3-4544-94c3-57bdd926b132` |
| 6 | `stratus-red-team_97ceecb3-71a7-49e1-96ca-8de943022b89` |
| 6 | `stratus-red-team_9a7ee5be-aba9-4a60-b717-ff670a004795` |
| 6 | `stratus-red-team_9c4dcbd3-552b-4088-8251-f47aef282e70` |
| 6 | `stratus-red-team_9fd4d08a-b8b9-46c0-a62c-25586b899c46` |
| 6 | `stratus-red-team_a0776c43-2062-49c4-b0e2-50abf89cf54f` |
| 6 | `stratus-red-team_a59bc09c-b0e1-4452-866a-7c9797f4fc44` |
| 6 | `stratus-red-team_ab36afac-4408-4a1b-90f1-5a54492d3b85` |
| 6 | `stratus-red-team_ade3bb94-4328-4a9c-b7b9-e2386e86253d` |
| 6 | `stratus-red-team_b0c1709f-feee-489c-a3b2-411244df3431` |
| 6 | `stratus-red-team_b0ed8c66-f989-4123-aaf0-63d95a6200a9` |
| 6 | `stratus-red-team_b8845820-4893-4c06-ad2f-816d80f58898` |
| 6 | `stratus-red-team_c09f7b44-4b14-4eb9-9e26-415f52d0e297` |
| 6 | `stratus-red-team_c85ffebe-7886-4be1-97b3-95d88ed9a9e2` |
| 6 | `stratus-red-team_c9ecc688-9193-4050-beae-1a75c577c8f3` |
| 6 | `stratus-red-team_cbc4997d-3403-4500-b470-8b4e89523696` |
| 6 | `stratus-red-team_cd8151f2-7bad-4ff6-8795-2b8eb5c44e7c` |
| 6 | `stratus-red-team_e26b89d0-7820-4505-8eae-ae40aa53a163` |
| 6 | `stratus-red-team_e39411c7-3c8e-4ac9-a7ed-4158f77b0bd1` |
| 6 | `stratus-red-team_e4d95f1c-1394-4302-95bd-c12db0647355` |
| 6 | `stratus-red-team_e670b324-d96c-4b88-9abe-e2d48a57fa02` |
| 6 | `stratus-red-team_ec318394-c80c-443a-b235-348ba7beed85` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_0065889b-0766-47f6-a26e-1505082b9693 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_01855577-b9a9-447a-a593-5135ba90587d botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_0d818121-ef2b-4c57-b4db-ffd4ea4da0d9 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_0ed140c4-a3d9-4653-98d6-1c2af7c2ad2d botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_1183e58b-aa28-479f-a6eb-8d4dd601dbdd botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_134dcb91-52fc-4ecc-8e0f-286d794e6333 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_1dc2b6df-b136-434a-bf92-1d6572324440 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_36498aad-73ea-4d03-ae03-111cb202d752 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_38222a82-bb40-4ef9-b5e4-57c2e8e0fde9 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_3927527d-e534-435d-b746-d93e5fc5345d botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_3bd1c30b-1d5e-4e95-a5f3-5ce96e8e2d5d botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_3c4f65ba-7be9-42e4-a554-5f9def433936 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_5a7fb1ec-4c07-4b0f-bc28-450ebddcc9f8 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_66393692-f3c1-49df-9b0f-57d3f51029fe botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_680e913f-ab57-489d-b19e-500941db5b0f botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_68ec3812-4c46-4f7c-8461-7fcbe6618535 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_6d91a006-9947-4a11-a99d-28e01796deef botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_70d216bf-b593-4061-a4f0-fa3005b8a818 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_759c25bb-4086-46ca-bade-236f1514e84c botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_7ef62dc9-10b0-433d-bcbf-16176cf65aa6 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_80b86c89-41d9-416b-8a56-5c4184425ec3 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_85429da1-3013-4a19-8490-68abb68f46db botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_8d5e8fda-1673-4ff8-9c11-85506dfabadb botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_97ceecb3-71a7-49e1-96ca-8de943022b89 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_9c4dcbd3-552b-4088-8251-f47aef282e70 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_9fd4d08a-b8b9-46c0-a62c-25586b899c46 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_a0776c43-2062-49c4-b0e2-50abf89cf54f botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_a59bc09c-b0e1-4452-866a-7c9797f4fc44 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_c85ffebe-7886-4be1-97b3-95d88ed9a9e2 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_c9ecc688-9193-4050-beae-1a75c577c8f3 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_e39411c7-3c8e-4ac9-a7ed-4158f77b0bd1 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_e670b324-d96c-4b88-9abe-e2d48a57fa02 botocore/1.18.6` |
| 5 | `aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_f7f3432c-7177-45be-9be2-1d94c5c8fa4c botocore/1.18.6` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_06799481-cd97-451f-abfd-0dc477def5b9 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_0b3cd7f4-ec26-4256-8edc-c02eff621191 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_0f7c7730-0e78-4a07-9e47-f3b9e2716627 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_159fc52b-d6d7-4bf2-8d7c-6c214b7aa751 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_193ae291-dbdf-4d11-a98d-13f5d1496a38 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_2beacc4a-d166-44d2-8b60-d119b4108558 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_32d464f6-ddcc-43cd-9b54-29b6ecbf254c HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_35b2fef3-7ec3-4f9d-ba82-1a8849241052 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_3b93f6ef-4968-4e8e-9ee1-174c23bf3f5d HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_448ae536-8cd4-48e4-814d-2445a4290e87 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_453f06f5-5e23-4b51-8673-a7a5dee36b44 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_455c9a6c-e33b-4786-94fb-8a6cbca67d76 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_4eaefc8f-5adb-4f1c-b59b-f496d3036fdb HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_530dac7b-d566-4bf9-b841-2a62ebc9c68b HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_581470a0-0d38-495e-84c3-04a993b5ba0d HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_5cc3ce8f-8a47-42e4-9a5d-83ad6a8229b2 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_70a749a9-8b89-4485-b0d1-d1faca30f09c HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_72338a11-98b7-4049-8c39-9310505e1079 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_75674323-c5d8-4ac9-a445-fc346a78fd3a HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_804bd6ce-613f-40ec-a8af-ee0853bf1788 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_85965593-8b7c-4397-8fa3-32b76e351422 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_85aa8cdd-e18d-4033-8e2e-6b606063e013 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_9367227c-ef4c-4b19-b291-dade64682613 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_936eb299-ec8b-4ec3-ad08-3d25c40fe53f HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_9d3c5fa0-0fbc-4f38-9484-955fed13095b HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_a1bfaa64-6ddd-4958-853f-81e0bc939eb7 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_a1e82bd5-6be1-4db5-8f11-d639f658fd9d HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_a22faa0e-841b-440e-a40d-65faa6fac5f9 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_a2b345df-766c-4516-be18-1c096c3de98d HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_a46603dd-6f1e-4309-81ff-f04927348eeb HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_aa979967-4940-4bae-b84d-0d20fbef1941 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_ae79034e-bcb7-4c7c-b48e-5b4633f12fca HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_b80803ec-df17-4f69-adcd-0a0b615c816e HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_c0d33676-2d3b-4546-bca6-47c203907c17 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_c91888c0-2012-4450-9099-7a3edc7d5bb5 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_ca1063c4-7dd1-453d-aa5d-0f34a30f9c9b HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_e8fe67d4-c915-492e-b743-8a2a1e701535 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_ee34c496-2fb2-4f45-8c67-cce2687ee260 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_efd2ca8a-4401-4f06-93df-cd739ff57130 HashiCorp-terraform-exec/0.21.0` |
| 4 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go/1.44.20 (go1.17.6; windows; amd64) stratus-red-team_fb9817dc-bbe1-4fe3-9c0f-8ef0a9fe1156 HashiCorp-terraform-exec/0.21.0` |
| 4 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,D,Z,b cfg/retry-mode#legacy botocore/1.43.62]` |
| 4 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,D,Z,C cfg/retry-mode#legacy botocore/1.43.62` |
| 4 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,C,b,Z,D cfg/retry-mode#legacy botocore/1.43.62` |
| 4 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,D,Z,b cfg/retry-mode#legacy botocore/1.43.62` |
| 4 | `stratus-red-team_03e5d9c5-28d8-4d18-a413-9df55e25abcd` |
| 4 | `stratus-red-team_16479a61-ce3d-4ed8-bfc1-eefc65c25afb` |
| 4 | `stratus-red-team_1fee944e-db45-43f8-965d-2d8a9f49afbd` |
| 4 | `stratus-red-team_25149284-6f10-4b37-85e8-c1a8bb5736ba` |
| 4 | `stratus-red-team_2c5d0094-7db7-4c1a-8fb0-ac36506cdd19` |
| 4 | `stratus-red-team_2f771373-bb11-4303-bbcc-cd283d5e8dfd` |
| 4 | `stratus-red-team_3b244ff9-3edd-4bc8-b191-51e0b999367c` |
| 4 | `stratus-red-team_43448385-feed-4a1a-a63c-fc67b237d446` |
| 4 | `stratus-red-team_43450c86-aa2a-487e-a08f-fea296be200b` |
| 4 | `stratus-red-team_4be5ab43-26c4-4703-957e-7331075d1967` |
| 4 | `stratus-red-team_62cddacc-d31d-4d36-a65d-b9544a43caf3` |
| 4 | `stratus-red-team_7392050f-b29b-4525-ba6f-7bd820417c7c` |
| 4 | `stratus-red-team_7fd90775-dd2c-4444-b6ed-2a3cb7b60db0` |
| 4 | `stratus-red-team_9129bb8c-7c24-4317-a60e-2bcada6f6dec` |
| 4 | `stratus-red-team_9b95b99a-5389-4500-b12b-e18040348170` |
| 4 | `stratus-red-team_9c033366-12f4-44f9-b0a1-9e63a53156ac` |
| 4 | `stratus-red-team_9d41f27d-db76-412f-97d6-cddf1cc8afd5` |
| 4 | `stratus-red-team_9fdc44c2-a69a-407d-b861-939c8070db6c` |
| 4 | `stratus-red-team_a056161c-69ec-4b68-859d-d94aac8d578f` |
| 4 | `stratus-red-team_afb7a478-d67b-4b18-a7c0-aa64fea3ca1b` |
| 4 | `stratus-red-team_bc505452-b111-4f27-a771-a42ec9113eb1` |
| 4 | `stratus-red-team_c14e1c1c-a8bd-4ddc-a225-c3b5012e6d4f` |
| 4 | `stratus-red-team_c850aa57-2769-49d9-9469-d1329269ab0f` |
| 4 | `stratus-red-team_cee4fa4b-6773-4336-93e0-4046e4b18962` |
| 4 | `stratus-red-team_d1ceffc4-2b32-4df7-a962-e061b699447c` |
| 4 | `stratus-red-team_f478fad8-1e62-4f1b-bf9d-859eb6ee2f7b` |
| 4 | `stratus-red-team_fee9d018-f0c9-419b-892a-fbf89846c7e1` |
| 3 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,C,D,b cfg/retry-mode#legacy botocore/1.43.62]` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,Z,n,b,D cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,b,D,n,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,n,b,D,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,b,n cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,D,b,n cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,n,D,b cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,D,C,Z,b cfg/retry-mode#legacy botocore/1.43.62` |
| 3 | `stratus-red-team_1ba562f9-db46-46a7-ab69-35a266bb9966` |
| 3 | `stratus-red-team_2b809e60-1b3c-43a6-9ae6-de973bd2d66e` |
| 3 | `stratus-red-team_2cdc613e-6da8-4c3f-b435-0256cd250953` |
| 3 | `stratus-red-team_3548e554-6840-41d1-8e42-100053c9c086` |
| 3 | `stratus-red-team_3dd6f4e7-88ab-4007-a5a1-c778513f6d92` |
| 3 | `stratus-red-team_4a6f52d3-a6f3-4c68-a144-b9923ef6e77b` |
| 3 | `stratus-red-team_50cbe298-395e-4b90-a821-2c6f2f8ec033` |
| 3 | `stratus-red-team_5f5b7064-3b78-45b1-bdc1-1e4c6a1419ed` |
| 3 | `stratus-red-team_6067f244-70a6-451d-a40c-b7065cd25c2c` |
| 3 | `stratus-red-team_6592df55-c85d-4049-a6b9-b541f6ec8b82` |
| 3 | `stratus-red-team_694254aa-e110-44d2-b859-a0a9110b97f3` |
| 3 | `stratus-red-team_6b8243c6-1d59-4750-9c29-c62df3a2e9f4` |
| 3 | `stratus-red-team_6f8cce5c-33c3-4c8e-b05f-b3bc23008d40` |
| 3 | `stratus-red-team_77fd6fa2-10ce-4e20-a25e-0482aa51b48f` |
| 3 | `stratus-red-team_7e18cb7e-a06c-4748-b026-a97a046a9ff4` |
| 3 | `stratus-red-team_81ec87e5-f4b7-4fe8-bbbd-3dc322dba8a9` |
| 3 | `stratus-red-team_85e4db83-4852-44c5-bc33-cc185ce016bb` |
| 3 | `stratus-red-team_8a502213-6680-417c-9bb7-37e992814c4c` |
| 3 | `stratus-red-team_9a119c37-2e08-4f0d-b86e-e8e1068a82c7` |
| 3 | `stratus-red-team_ab3da51d-cf3c-42dc-aae0-1e16faddab5b` |
| 3 | `stratus-red-team_bd7544b6-c9f3-4cff-9919-81e0dd5e7aa4` |
| 3 | `stratus-red-team_d7b72929-e623-46c5-b69b-ed89619cccc8` |
| 3 | `stratus-red-team_ea3a3cf5-0bca-40f7-abdf-c732cd528d8f` |
| 3 | `stratus-red-team_ea46348d-8e0c-407b-a54e-9afb43a36388` |
| 3 | `stratus-red-team_ea4c1234-2555-41e5-abb7-8ee56b511ce5` |
| 3 | `stratus-red-team_ef74e3c2-98d1-4707-ac6a-a2a527d56a95` |
| 3 | `stratus-red-team_f6dcf64e-c3b5-4d07-b116-58f6a967804a` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_08935a2f-563c-4fe5-af31-47dcc232b411 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_0dadd9e6-0aba-4dbd-ac82-52444f2ceb4d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_0ee4d8e9-8a0d-47f8-89a1-80a655fd9bf6 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_135ddfd8-a2ea-43b8-b3b2-188849a6df04 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_13f3765a-3355-4ddd-88ec-89461072f56f HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_16006a3e-d2a4-485a-82e1-50a664499c6d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_17f1bc5b-b704-478e-b2cb-740b0823514d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_19d00bc1-9351-4cfa-a948-3d1d2f79f41f HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_1e1cc7d0-8688-439f-8c64-427e5ff3efa0 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_213fa33a-e301-4a63-bb95-e19fa8590b63 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_216ba731-154a-4327-a00a-044fcf493fc1 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_243db5c6-ed37-4d3c-9730-f8c58d23969a HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_24909598-cecc-470a-a000-60fd3b6a6f2c HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_24fd134a-ff75-4b21-8454-82b349fb0314 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_27817b1c-2ebe-493d-b813-ec4208874c6e HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_2a436d17-7f28-4056-b4f2-aa1727ee0711 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_2df010ac-9b9c-4dff-b995-bf61ed0d023d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_31bbbccc-34d7-4477-b51c-2f3fc2178abb HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_3a330630-5557-4e71-9adf-1e9a89cacc02 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_42cb69de-60bd-4c23-a517-5af0cae8f627 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_476a062b-65a9-4ca3-b808-30dc140ebcdb HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_4c3da6a5-2a14-4be2-986b-c3992d21ae90 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_4cc2c212-666a-456c-83d3-3ea4a4126fe1 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_56143f5e-9ee0-41cd-9e7f-b6e1c3507c92 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_588c673b-3568-404a-a142-3dd247ebbe55 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_5ab83a00-8179-42fd-924f-2e01c0f4cf4b HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_5f26e52b-75c5-4844-bb10-83ab6ed70ac4 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_60193c68-5e31-4aa9-b0a2-37f5050a684d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_63619dd6-00ee-47a2-9b2b-e59bba1a8a83 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_63dae7a5-43c3-4737-af37-723d4af39d94 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_64ab3cd8-afa4-4fc5-b42d-b9bc82fe23e0 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_69345d2f-a33a-4975-b599-f285f7ac3fad HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_6c7bcd2b-91e4-45c7-948a-77445e8be6ab HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_764bc535-8c73-4fa5-b305-786a465f99d1 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_7a41cd63-3d18-4148-8cdf-112d5d5a6d50 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_7c60a523-45b8-43bb-ba87-0140b3a9dcf6 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_7eb56b8a-cc90-4703-980c-20f60cf14bbb HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_7f11ca4e-37cb-4160-8f44-6fce371d5731 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_85c0b8da-bcb4-4425-8569-77723a2dffb5 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_8b4eb476-1501-4add-8bfe-46e8f8d78656 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_904b0e2c-8a3d-4e78-b384-21c9361d2102 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_9841554d-bee3-46c2-8cb9-440bf9f4760d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_9bb4fa01-5dc6-4f95-9eb7-49477d7113af HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_a0e455f4-9458-4ba0-ad08-a36b6afd3126 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_a2424fa2-00e1-4d2d-aa6d-2f71fff80254 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_a3232c57-f34e-4be5-a7f4-d2f2bb85a5bf HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_aa6a0e68-1e55-466b-9be5-aef04ea29e3c HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_aadd4383-c9e2-487f-8bf1-ac9d8fcac64e HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_ae535c7e-4e08-4ff9-bfca-caaae0b294dd HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_b25f00ce-9d3c-4d79-abf0-c7dd0756224f HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_b2ccf214-83eb-4fb0-8717-5650a4eaa253 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_b7a49ad3-59a0-406a-9c55-833a6b46f7a3 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_ba02f1c1-bdb8-48c2-962c-ae0669627b66 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_bd7e4f61-d50b-4ad2-aeb2-9c16e5a91935 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_c3472485-014e-4584-92b0-923089f88fe1 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_c3aea51f-5a0b-47c7-8f7d-44b3269cad8a HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_c605f7c8-fa36-457f-ad36-19680e907daa HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_c75bb3a5-0500-4aac-ad44-f66d5de289c6 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_c9ca75f5-6c0f-407e-ae97-05f59ced818d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_cb8e2036-9253-4c89-8983-32c5d1186f88 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_d013cbc5-5e54-48fa-9d7b-4e3fb6f57bc7 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_d13d6c9a-3111-42fb-bf06-46003fe091e5 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_d7bf6f08-9372-45d9-92a3-22c7f88a04a1 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_dc50dab4-d1d5-4286-b3de-4dd77c81a4f0 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e1fceba6-ac4d-4633-a8e2-d7966fb9b3b4 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e26bc978-6230-43ad-be44-e9a7e664c9c0 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e4ac97f9-02ba-4218-a32c-cdb3e2a57b58 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e6089782-e55e-41d7-b5ea-dc0549e10363 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e71e7d88-09ec-47be-a0ab-4ff1df23ce1f HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e7a56b46-d0f5-4d22-9209-38f33145aba5 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_e8666868-4a7a-4178-9724-0be19211156a HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_eec612ef-2030-462b-ac01-fc46f4891c8a HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_efb3c4e6-14ee-4112-af9c-4128139a61f6 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_f0795d6d-858a-4e13-9aab-088663705de1 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_f85e4bb0-4cd7-4cd3-87a3-c892d650c2bd HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_fb31c8e0-3114-4d7f-b646-497666e9400e HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_fbdf5968-5a08-41f6-a3ae-7da3566f29e4 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/4.67.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.18.0 os/windows lang/go/1.19.8 md/GOOS/windows md/GOARCH/amd64 api/iam/1.19.12 stratus-red-team_fdec9321-07ef-41ee-a2fe-ebbafc765bda HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_06799481-cd97-451f-abfd-0dc477def5b9 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_0b3cd7f4-ec26-4256-8edc-c02eff621191 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_0f7c7730-0e78-4a07-9e47-f3b9e2716627 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_159fc52b-d6d7-4bf2-8d7c-6c214b7aa751 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_193ae291-dbdf-4d11-a98d-13f5d1496a38 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_2beacc4a-d166-44d2-8b60-d119b4108558 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_32d464f6-ddcc-43cd-9b54-29b6ecbf254c HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_35b2fef3-7ec3-4f9d-ba82-1a8849241052 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_3b93f6ef-4968-4e8e-9ee1-174c23bf3f5d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_448ae536-8cd4-48e4-814d-2445a4290e87 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_453f06f5-5e23-4b51-8673-a7a5dee36b44 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_455c9a6c-e33b-4786-94fb-8a6cbca67d76 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_4eaefc8f-5adb-4f1c-b59b-f496d3036fdb HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_530dac7b-d566-4bf9-b841-2a62ebc9c68b HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_581470a0-0d38-495e-84c3-04a993b5ba0d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_5cc3ce8f-8a47-42e4-9a5d-83ad6a8229b2 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_70a749a9-8b89-4485-b0d1-d1faca30f09c HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_72338a11-98b7-4049-8c39-9310505e1079 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_75674323-c5d8-4ac9-a445-fc346a78fd3a HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_804bd6ce-613f-40ec-a8af-ee0853bf1788 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_85965593-8b7c-4397-8fa3-32b76e351422 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_85aa8cdd-e18d-4033-8e2e-6b606063e013 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_9367227c-ef4c-4b19-b291-dade64682613 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_936eb299-ec8b-4ec3-ad08-3d25c40fe53f HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_9d3c5fa0-0fbc-4f38-9484-955fed13095b HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_a1bfaa64-6ddd-4958-853f-81e0bc939eb7 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_a1e82bd5-6be1-4db5-8f11-d639f658fd9d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_a22faa0e-841b-440e-a40d-65faa6fac5f9 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_a2b345df-766c-4516-be18-1c096c3de98d HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_a46603dd-6f1e-4309-81ff-f04927348eeb HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_aa979967-4940-4bae-b84d-0d20fbef1941 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_ae79034e-bcb7-4c7c-b48e-5b4633f12fca HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_b80803ec-df17-4f69-adcd-0a0b615c816e HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_c0d33676-2d3b-4546-bca6-47c203907c17 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_c91888c0-2012-4450-9099-7a3edc7d5bb5 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_ca1063c4-7dd1-453d-aa5d-0f34a30f9c9b HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_e8fe67d4-c915-492e-b743-8a2a1e701535 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_ee34c496-2fb2-4f45-8c67-cce2687ee260 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_efd2ca8a-4401-4f06-93df-cd739ff57130 HashiCorp-terraform-exec/0.21.0` |
| 2 | `APN/1.0 HashiCorp/1.0 Terraform/1.3.10 (+https://www.terraform.io) terraform-provider-aws/dev (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.16.4 os/windows lang/go/1.17.6 md/GOOS/windows md/GOARCH/amd64 api/iam/1.18.4 stratus-red-team_fb9817dc-bbe1-4fe3-9c0f-8ef0a9fe1156 HashiCorp-terraform-exec/0.21.0` |
| 2 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,b,Z cfg/retry-mode#legacy botocore/1.43.62]` |
| 2 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,C,Z cfg/retry-mode#legacy botocore/1.43.62]` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,D,n,Z,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,n,D,Z,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,n,Z,D,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,n,Z,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,n,b,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,n,b,C cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,Z,n cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,n,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,n,C,b,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,n,Z,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,C,D,n,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,C,n,D,b cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,C,D,n cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,n,C,D cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,n,D cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,n,b,D cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,C,Z,n,D cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,D,Z,C,n cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,Z,b,D cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,b,D,Z,C cfg/retry-mode#legacy botocore/1.43.62` |
| 2 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,b,Z,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_0065889b-0766-47f6-a26e-1505082b9693 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_01855577-b9a9-447a-a593-5135ba90587d botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_0d818121-ef2b-4c57-b4db-ffd4ea4da0d9 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_0ed140c4-a3d9-4653-98d6-1c2af7c2ad2d botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_1183e58b-aa28-479f-a6eb-8d4dd601dbdd botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_134dcb91-52fc-4ecc-8e0f-286d794e6333 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_1dc2b6df-b136-434a-bf92-1d6572324440 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_36498aad-73ea-4d03-ae03-111cb202d752 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_38222a82-bb40-4ef9-b5e4-57c2e8e0fde9 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_3927527d-e534-435d-b746-d93e5fc5345d botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_3bd1c30b-1d5e-4e95-a5f3-5ce96e8e2d5d botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_3c4f65ba-7be9-42e4-a554-5f9def433936 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_5a7fb1ec-4c07-4b0f-bc28-450ebddcc9f8 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_66393692-f3c1-49df-9b0f-57d3f51029fe botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_680e913f-ab57-489d-b19e-500941db5b0f botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_68ec3812-4c46-4f7c-8461-7fcbe6618535 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_6d91a006-9947-4a11-a99d-28e01796deef botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_70d216bf-b593-4061-a4f0-fa3005b8a818 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_759c25bb-4086-46ca-bade-236f1514e84c botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_7ef62dc9-10b0-433d-bcbf-16176cf65aa6 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_80b86c89-41d9-416b-8a56-5c4184425ec3 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_85429da1-3013-4a19-8490-68abb68f46db botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_8d5e8fda-1673-4ff8-9c11-85506dfabadb botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_97ceecb3-71a7-49e1-96ca-8de943022b89 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_9c4dcbd3-552b-4088-8251-f47aef282e70 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_9fd4d08a-b8b9-46c0-a62c-25586b899c46 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_a0776c43-2062-49c4-b0e2-50abf89cf54f botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_a59bc09c-b0e1-4452-866a-7c9797f4fc44 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_c85ffebe-7886-4be1-97b3-95d88ed9a9e2 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_c9ecc688-9193-4050-beae-1a75c577c8f3 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_e26b89d0-7820-4505-8eae-ae40aa53a163 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_e39411c7-3c8e-4ac9-a7ed-4158f77b0bd1 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_e670b324-d96c-4b88-9abe-e2d48a57fa02 botocore/1.18.6]` |
| 1 | `[aws-cli/1.18.147 Python/2.7.18 Linux/4.14.355-284.741.amzn2.x86_64 exec-env/stratus-red-team_f7f3432c-7177-45be-9be2-1d94c5c8fa4c botocore/1.18.6]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,Z,D,b cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,b,D,Z cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,b,Z,n cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,n,b,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,Z,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,n,b,Z,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,C,b,D,n cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,C,n,D,b cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,D,b,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,D,n,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,n,C,b,D cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,Z,C,n,D cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,Z,D,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,D,b,Z,C cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `[aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,b,C,D,Z cfg/retry-mode#legacy botocore/1.43.62]` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,D,n,b,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,Z,D,b,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,Z,D,n,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,Z,b,D,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,Z,n,D,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,b,D,Z,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,b,n,D,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,b,n,Z,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/C,n,D,b,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,Z,b,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,Z,n,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,C,b,n,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,C,b,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,b,C,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,Z,b,n,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,n,C,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,b,n,Z,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,n,Z,b,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/D,n,b,C,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,C,b,n,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,D,C,n,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,D,b,C,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,D,n,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,D,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,D,n,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,b,n,D,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,n,C,b,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,n,D,b,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/Z,n,b,D,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,C,D,n,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,C,n,D,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,D,C,n,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,D,Z,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,D,Z,n,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,D,n,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,Z,C,n,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,Z,D,n cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,Z,n,C,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,C,D,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,C,Z,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,D,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,Z,C,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/b,n,Z,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,C,Z,D,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,D,Z,C,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,D,b,Z cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,Z,C,D,b cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,Z,C,b,D cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `aws-cli/1.46.0 md/Botocore#1.43.62 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.14.4 md/pyimpl#CPython m/n,Z,D,b,C cfg/retry-mode#legacy botocore/1.43.62` |
| 1 | `stratus-red-team_00128583-ebe9-4a56-aa45-11df6e86436f` |
| 1 | `stratus-red-team_00ed1eb8-55d4-4464-b908-bfcf981b692a` |
| 1 | `stratus-red-team_0245de48-5031-474b-ab28-d28a341d2a49` |
| 1 | `stratus-red-team_02a8ebbb-1b21-4175-aad9-f735afb0146d` |
| 1 | `stratus-red-team_03320f37-52ac-41ba-85af-e174a1c0305f` |
| 1 | `stratus-red-team_034650fb-fc35-4b2d-8eb8-697a889e0b19` |
| 1 | `stratus-red-team_0389e4af-2a27-4584-b028-0dcc4673122c` |
| 1 | `stratus-red-team_03963035-72b6-46d2-826e-87c73e72e38d` |
| 1 | `stratus-red-team_0437862b-493a-4ffb-8329-1563b876200d` |
| 1 | `stratus-red-team_058d9181-3390-4260-bd15-e05183435317` |
| 1 | `stratus-red-team_05dd64ff-1f91-434c-99c7-e94ed0ed7ffb` |
| 1 | `stratus-red-team_06006a13-d1a2-43b3-942c-9812c34a03cd` |
| 1 | `stratus-red-team_06213f5f-e5b0-46bc-896f-8c614ee90ff1` |
| 1 | `stratus-red-team_06ac19d4-431c-4473-9d91-8e32c0029556` |
| 1 | `stratus-red-team_071d83ef-4489-45fe-a4d8-54b1bb2927be` |
| 1 | `stratus-red-team_07788e74-6f34-45e3-aa12-13c8d037b1d5` |
| 1 | `stratus-red-team_07ae0c64-bff5-41f1-a323-9c8a54513f98` |
| 1 | `stratus-red-team_07e17d37-a315-4dd3-a660-08428e59fb6d` |
| 1 | `stratus-red-team_0913d8e4-5a9c-48e3-80fd-84c46468d08a` |
| 1 | `stratus-red-team_0924bd6f-9e66-4f7d-9973-d0505dfa3fcf` |
| 1 | `stratus-red-team_0a2306a7-663c-43b8-9052-2a7dbbd2212a` |
| 1 | `stratus-red-team_0afe9969-a2f9-4238-8695-3757201ab87c` |
| 1 | `stratus-red-team_0c4de7e1-220a-446b-bafa-6e1a6035b2c5` |
| 1 | `stratus-red-team_0c6b7237-f1b5-4ee6-b48c-f06231d46187` |
| 1 | `stratus-red-team_0cf503e0-2885-40c0-9899-d042cd570b9a` |
| 1 | `stratus-red-team_0d20eb9a-fcb0-4eda-8d29-47eb051bfbf8` |
| 1 | `stratus-red-team_0e1309c1-f44d-443f-b207-728cbedee3cf` |
| 1 | `stratus-red-team_0e47d32a-ee0c-4f20-aa19-d129f1d28baa` |
| 1 | `stratus-red-team_10a19ad2-c5f7-4b78-bb75-b85eecfe2b48` |
| 1 | `stratus-red-team_11013077-9035-4618-b54b-929e630521db` |
| 1 | `stratus-red-team_115c7e37-d6b2-4cf3-8c6d-9f626d0f3586` |
| 1 | `stratus-red-team_11e957db-bb43-4cc7-ab34-00cf9816167b` |
| 1 | `stratus-red-team_12990917-4ba4-40e3-9e0d-9c277fd433d7` |
| 1 | `stratus-red-team_12ce7b38-2e6f-450a-bf28-9b3d8d28a772` |
| 1 | `stratus-red-team_141143a3-e159-4553-a1d5-8cc2da8f44cd` |
| 1 | `stratus-red-team_16af3a92-796c-48be-8c88-ed4c4c26524f` |
| 1 | `stratus-red-team_199af5bd-1e54-4368-96d7-855c04cf93da` |
| 1 | `stratus-red-team_1a8644ac-a8c9-49b0-8a4a-5d26c2d46968` |
| 1 | `stratus-red-team_1a86cf1d-6d38-4fce-ae20-13586593d2ca` |
| 1 | `stratus-red-team_1ab6328f-dc6a-4203-a8a9-7751b6c7670f` |
| 1 | `stratus-red-team_1be0c908-79e4-4219-a018-7cfbb1610247` |
| 1 | `stratus-red-team_1f4f6b87-5681-434e-ae3f-a4749774ccd8` |
| 1 | `stratus-red-team_20b619c5-3432-4c1e-a164-ea96be4b40eb` |
| 1 | `stratus-red-team_21dee328-110d-4086-8462-d5b824635cf1` |
| 1 | `stratus-red-team_230c6687-8654-4cba-abc1-48535aa132a6` |
| 1 | `stratus-red-team_2515401e-34a4-48eb-8110-698c83076100` |
| 1 | `stratus-red-team_2523e98a-2c61-49b2-b806-aec91477efd8` |
| 1 | `stratus-red-team_2531960f-0ac3-4b1e-bf1a-51c36cd3bc54` |
| 1 | `stratus-red-team_256ab01f-c9cb-4117-9b9a-7f134b6db821` |
| 1 | `stratus-red-team_25b4375f-4258-41c6-b4d0-dabb97516f2f` |
| 1 | `stratus-red-team_26063dd8-c06b-4e2d-b7eb-5626e981b289` |
| 1 | `stratus-red-team_264ac7b5-5ef6-4ba7-a182-c501935a5672` |
| 1 | `stratus-red-team_26860077-f3cc-4c0b-b6ab-83ba372c9a11` |
| 1 | `stratus-red-team_271303be-0504-4a3c-9a62-7251047cf2d5` |
| 1 | `stratus-red-team_275e8252-a1f7-400b-8671-792740bea5c6` |
| 1 | `stratus-red-team_28421cbf-5456-4455-9a8b-aa9de80b8a4d` |
| 1 | `stratus-red-team_28ddbf15-36ef-404f-9c56-bb4e33d3f0a5` |
| 1 | `stratus-red-team_2988b044-4b63-4ec6-8ed0-420ca1e9ce75` |
| 1 | `stratus-red-team_2a02b64f-ad21-4377-9171-08623f15b2d2` |
| 1 | `stratus-red-team_2a0f4eb8-5b84-4280-9314-4cc7d64a466a` |
| 1 | `stratus-red-team_2ac3b81e-2763-4986-bcf5-ed31ac9e4b36` |
| 1 | `stratus-red-team_2afd1e4a-c337-4670-aa3d-d9dcbda61208` |
| 1 | `stratus-red-team_2b204e05-52fa-4404-a703-bcd3c0f7fbf9` |
| 1 | `stratus-red-team_2b370549-b40c-4dfb-a942-c5b1b65c6b36` |
| 1 | `stratus-red-team_2bbe365a-9604-4558-91d9-cc6705ecbe1d` |
| 1 | `stratus-red-team_2bd39c35-93bd-4263-9210-1b67612aa4a0` |
| 1 | `stratus-red-team_2f898ed2-2747-4fa2-a5b3-057bac68267f` |
| 1 | `stratus-red-team_3053aa2d-2c79-43ca-99ea-8862eee11d1f` |
| 1 | `stratus-red-team_3155731e-cec8-4e8a-b4b2-d160f14de42d` |
| 1 | `stratus-red-team_32cd08ee-ed06-426b-b816-0b986ff5a05f` |
| 1 | `stratus-red-team_32d92123-7160-48fc-b61e-3c4c7bac5c05` |
| 1 | `stratus-red-team_3362eaf0-62df-474e-8ef4-f98e08cf70c1` |
| 1 | `stratus-red-team_33b74f1e-72d4-4248-becb-b3940e6ccb4f` |
| 1 | `stratus-red-team_33c5848e-c1d4-4454-8279-7d3cea896146` |
| 1 | `stratus-red-team_34b220ff-d110-49d6-b68c-314583254762` |
| 1 | `stratus-red-team_34b3e245-9b0e-4df0-8a37-97237591fcaa` |
| 1 | `stratus-red-team_35553b33-d07c-4186-8f4d-48abcd2bf830` |
| 1 | `stratus-red-team_3603c221-faf8-4d19-aa0d-15c44cf5c5d3` |
| 1 | `stratus-red-team_36c0a241-4c36-4670-8082-5c9f5589cadf` |
| 1 | `stratus-red-team_37a22d76-be6a-4052-af1d-ccf790857af0` |
| 1 | `stratus-red-team_386e8615-06eb-44af-99e6-17584b74ec65` |
| 1 | `stratus-red-team_387b9790-81a7-446d-ad1b-eb987662f7c6` |
| 1 | `stratus-red-team_38c00fab-cb76-494d-abfd-77d4c140aa87` |
| 1 | `stratus-red-team_3a895816-0a39-47b5-af66-8084deb920a4` |
| 1 | `stratus-red-team_3abd85e1-6aa7-4d15-b700-23fecc8e93df` |
| 1 | `stratus-red-team_3b6da343-b1da-4454-a7fc-641aecb89a12` |
| 1 | `stratus-red-team_3c51eb98-c9e3-466c-b1b6-1cb01974d19d` |
| 1 | `stratus-red-team_3db6b0a4-2407-4215-bd84-ede5241c7766` |
| 1 | `stratus-red-team_3e4a455c-c2c3-4e7b-b99f-b16788f7624a` |
| 1 | `stratus-red-team_3e7455e8-f5e3-43c5-949b-18e602e4f8a4` |
| 1 | `stratus-red-team_3ee2895b-3f06-453a-9d1f-31a74fceef30` |
| 1 | `stratus-red-team_3ee742d0-7b45-4483-83cc-fa65596f4142` |
| 1 | `stratus-red-team_3f2fed29-a8b2-46ab-8be4-e7ee903fb230` |
| 1 | `stratus-red-team_3fb4f1c1-1263-46a4-855d-30f1eb4c56f1` |
| 1 | `stratus-red-team_42a8a6f7-c84b-436f-938e-35a25e257289` |
| 1 | `stratus-red-team_437140a5-448d-4593-9a75-28298a785517` |
| 1 | `stratus-red-team_44debc22-ed0c-40e1-a6cb-6c02d262b8a8` |
| 1 | `stratus-red-team_465fe35c-293a-405e-9074-50494b823175` |
| 1 | `stratus-red-team_466e8aa3-05e1-4c45-8749-c799bf03fad6` |
| 1 | `stratus-red-team_479fdfee-7fa7-4a48-9aca-90d43b97c4ff` |
| 1 | `stratus-red-team_48aab9b7-fb22-41b9-b0e4-795c303a495c` |
| 1 | `stratus-red-team_491dcfe6-7c69-4ac8-ae2e-05c4b7aa8c43` |
| 1 | `stratus-red-team_4bcf9264-0a03-4159-8564-cce9462df1b4` |
| 1 | `stratus-red-team_4bd75461-7593-4130-a871-63b0ca7619da` |
| 1 | `stratus-red-team_4be07580-f466-44cf-9deb-7f815281163d` |
| 1 | `stratus-red-team_4c36b736-4651-4327-9735-b909849ea764` |
| 1 | `stratus-red-team_4dc7f82d-189d-4761-8d5d-b5f7144d6559` |
| 1 | `stratus-red-team_4e3dcb36-e95b-4dd8-bf98-7a840efd0e06` |
| 1 | `stratus-red-team_4ee17acd-f1d4-4973-b571-5b8e4395611c` |
| 1 | `stratus-red-team_50a82679-b36d-4dbb-85d1-06345f40c549` |
| 1 | `stratus-red-team_517400c4-0a66-46c4-9c82-0e7e6b30b375` |
| 1 | `stratus-red-team_5183bf52-fcb5-4c10-bf21-c67063e1a92e` |
| 1 | `stratus-red-team_51fccd7f-cf4c-42ab-b90b-90c85a083b88` |
| 1 | `stratus-red-team_523f299a-fc3c-40c6-9273-db57cd5a3131` |
| 1 | `stratus-red-team_530c51e3-82e7-4933-9c10-ee724e8bc8a5` |
| 1 | `stratus-red-team_5355b922-5345-4493-b1b0-ad41845f7290` |
| 1 | `stratus-red-team_53790570-b636-4a16-8a0d-1118bfcacabb` |
| 1 | `stratus-red-team_5395ec3b-e056-4c84-814f-13bf3c977eb3` |
| 1 | `stratus-red-team_5463555c-88a7-4f30-ab42-0c00964559d8` |
| 1 | `stratus-red-team_54a51360-0e0f-4a15-bfb6-5a3ce51dba32` |
| 1 | `stratus-red-team_555727d3-3506-43f6-b44a-78bd3dd58343` |
| 1 | `stratus-red-team_579a8c88-f6d6-443d-8f24-ddd572fb287b` |
| 1 | `stratus-red-team_57cabb62-9bf1-4cd3-99ac-aba473fad0c3` |
| 1 | `stratus-red-team_57f738ad-7141-4e20-b454-a074fd0cb5b5` |
| 1 | `stratus-red-team_5a0ff338-fff1-447f-a346-0f005e2092cb` |
| 1 | `stratus-red-team_5a11d84f-26b3-4900-9539-ae0bbc7ea012` |
| 1 | `stratus-red-team_5a909ba9-3e0b-484f-be76-01876915e358` |
| 1 | `stratus-red-team_5c5a6986-78b2-4120-abc7-275614ed9142` |
| 1 | `stratus-red-team_5d4c5930-fe05-4bbf-9237-f0c11dcb0e0b` |
| 1 | `stratus-red-team_5de1654e-271d-40de-b9e1-93fce71f5747` |
| 1 | `stratus-red-team_5e72e3aa-7962-4fd3-9468-e4dad5a502be` |
| 1 | `stratus-red-team_6028dca4-5974-4844-bd8c-800494b3e0b8` |
| 1 | `stratus-red-team_611b77ae-c6ff-4436-ad1e-dd834f796cb1` |
| 1 | `stratus-red-team_61ccfae2-54ee-45e9-9d0d-6480c03eca0e` |
| 1 | `stratus-red-team_62cc63ae-732b-4cb1-844e-7633ba0ba589` |
| 1 | `stratus-red-team_636cc790-da51-49e7-9c70-73e2bae065ff` |
| 1 | `stratus-red-team_63b07e10-7e7c-4be3-ad25-2ccc84c4db66` |
| 1 | `stratus-red-team_63ee0301-f3ad-4af0-a5b3-6c739151e097` |
| 1 | `stratus-red-team_6532cad7-fbfc-43b5-bd27-2cf174cdbecc` |
| 1 | `stratus-red-team_658798cd-152b-4cbc-bdca-8b2ac92be6e5` |
| 1 | `stratus-red-team_65a030ca-a3c0-4eb5-a05c-333054a18542` |
| 1 | `stratus-red-team_679c0319-64d0-49c9-8e6a-6c053934575d` |
| 1 | `stratus-red-team_698b9e7e-e657-47ba-9536-f9d5041cd5d9` |
| 1 | `stratus-red-team_6abda1e7-c0c8-42ba-9b41-2d8ad9d2ea5e` |
| 1 | `stratus-red-team_6b825d90-b932-4df6-8956-f0ae9e01f291` |
| 1 | `stratus-red-team_6b9bfd2c-d614-4ea4-9c86-d165f568ba72` |
| 1 | `stratus-red-team_6bc6e2a0-6664-4414-a600-803b76ba0826` |
| 1 | `stratus-red-team_6c8577d7-61ed-4300-80df-7822b196c172` |
| 1 | `stratus-red-team_6d09b78f-8348-40fd-a160-f1f5190f8829` |
| 1 | `stratus-red-team_6da856f8-e798-4fdb-8f68-46b2aeaf16d1` |
| 1 | `stratus-red-team_6db83576-4469-47a2-8be1-5ef24065d105` |
| 1 | `stratus-red-team_6e7563c2-d9fd-4c55-9777-6d00619e0342` |
| 1 | `stratus-red-team_6ec59787-40b5-432a-a86a-05fc242b82e9` |
| 1 | `stratus-red-team_6ef4dcfd-a08b-471c-a7bd-4013bd4d371f` |
| 1 | `stratus-red-team_705f13c1-68a8-4369-934e-69293b771cdf` |
| 1 | `stratus-red-team_716690ca-be73-4dfa-8b1c-096ad6fd9dff` |
| 1 | `stratus-red-team_73edcf01-c7f6-4bcf-8028-bd40885bd1ae` |
| 1 | `stratus-red-team_7543a1dc-0af3-4f83-bb97-bdeae90d0fc8` |
| 1 | `stratus-red-team_761c229b-e0a9-420b-a1ce-2d5b422ee80f` |
| 1 | `stratus-red-team_76bd156f-f212-46f8-9457-be221bc4f33c` |
| 1 | `stratus-red-team_7796f311-f477-4edf-8842-cfbb01914154` |
| 1 | `stratus-red-team_77f60bc9-8097-4881-b70f-28dcb9a173b3` |
| 1 | `stratus-red-team_7a3cf4dc-e24a-46d6-a181-b8ed5df2dfa0` |
| 1 | `stratus-red-team_7a65cd69-6377-40f1-af8d-f718a9dd764d` |
| 1 | `stratus-red-team_7a8a2683-a5a2-45fc-b4ef-61790bd73e6a` |
| 1 | `stratus-red-team_7aeef1c9-e4c4-40fb-9648-812fbbafed88` |
| 1 | `stratus-red-team_7b029d82-362b-4d79-8cbd-5fad08dac962` |
| 1 | `stratus-red-team_7b3d8de9-8bc5-48fe-91db-d7beaee5277c` |
| 1 | `stratus-red-team_7b6b08bb-ef55-4846-9a08-2ce7a451af93` |
| 1 | `stratus-red-team_7c734083-5b2e-4ce6-aabd-c7a961504e31` |
| 1 | `stratus-red-team_7c9d9092-1e52-4a8a-87b4-77a93fbd35c6` |
| 1 | `stratus-red-team_7cb3ac5c-3337-436b-99e9-4e40f53b7219` |
| 1 | `stratus-red-team_7d0b9dec-4641-4b1e-b93c-3c59e8237522` |
| 1 | `stratus-red-team_7d2e183b-8896-49eb-88db-6b6da152875b` |
| 1 | `stratus-red-team_7d5416d5-c7ab-4f8f-8650-94ff6b9202ea` |
| 1 | `stratus-red-team_7dd6269b-ae1c-468f-9e3b-e4de700f3119` |
| 1 | `stratus-red-team_8114f93d-6ac8-489b-b80f-c9d5f5a6d122` |
| 1 | `stratus-red-team_81526c25-f7db-478b-a68f-9ff0c7ca5832` |
| 1 | `stratus-red-team_8270278e-2e46-414d-83eb-68b115a8242f` |
| 1 | `stratus-red-team_8327f37a-38ea-447a-be04-a67aff988cc7` |
| 1 | `stratus-red-team_849f054a-ef95-49d9-b7eb-ac49fe05cb25` |
| 1 | `stratus-red-team_8534295d-3da3-4cd9-a2a8-d1ee3308843b` |
| 1 | `stratus-red-team_854dcdbd-7a82-41b6-bcd8-3d75c0cd4221` |
| 1 | `stratus-red-team_860af1fb-776a-4e71-a6f1-9ea2cd8aef7f` |
| 1 | `stratus-red-team_876cd87e-77d6-40cd-b06b-d29bda0574e3` |
| 1 | `stratus-red-team_8776c399-e8b4-44ab-b620-881bda8d6034` |
| 1 | `stratus-red-team_879ad6df-05bb-45ba-90e4-2fcb9249bf46` |
| 1 | `stratus-red-team_88c440db-569a-4c59-ac05-095112e72cf8` |
| 1 | `stratus-red-team_89769f19-5502-4c77-9984-77416762e87d` |
| 1 | `stratus-red-team_8982299b-3fbb-46ff-b0fa-1698902cb4d6` |
| 1 | `stratus-red-team_898b00b9-efe1-44eb-85ca-01fc0f24434d` |
| 1 | `stratus-red-team_8a548661-fce5-4a8e-a50b-a658519d2324` |
| 1 | `stratus-red-team_8ad19f0c-169a-4b02-b183-74183501e6c8` |
| 1 | `stratus-red-team_8b24accf-07db-49c8-b357-90e213701416` |
| 1 | `stratus-red-team_8b392f2b-974a-4765-9d45-b72fda6cf34a` |
| 1 | `stratus-red-team_8bc1c10c-3863-4a9f-80a2-a50c4693bc68` |
| 1 | `stratus-red-team_8c348f92-463f-41bc-abbf-6def5039c3d0` |
| 1 | `stratus-red-team_8c592e5a-80b1-41fc-a104-e6bb289352a7` |
| 1 | `stratus-red-team_8d5b534c-0848-424d-81fa-b31006661f2c` |
| 1 | `stratus-red-team_8ddc7419-235e-4d6c-8e02-f09aff5bbcaf` |
| 1 | `stratus-red-team_8de1227d-3526-4471-826c-fc24c86b22a6` |
| 1 | `stratus-red-team_8faed5f8-1cd4-44ce-a187-4b30f0b0d21a` |
| 1 | `stratus-red-team_90428cca-2877-4331-87aa-6c3d9a23b0cf` |
| 1 | `stratus-red-team_913bc82c-23a9-41d1-8a82-efdc80139026` |
| 1 | `stratus-red-team_918196e4-a1fc-4371-bcbf-dca01c4bcbac` |
| 1 | `stratus-red-team_91911ee6-3f28-47ca-8f6f-bd6e0406ea28` |
| 1 | `stratus-red-team_9211de81-91f6-408e-bdf0-06bb0157efba` |
| 1 | `stratus-red-team_9302b5fe-a555-4787-85e5-43fe3a816e8d` |
| 1 | `stratus-red-team_93557a13-6535-490e-849a-a7322cbf769a` |
| 1 | `stratus-red-team_94df1ea7-f1e0-4a93-a2c5-ffe4d078eb27` |
| 1 | `stratus-red-team_958c7950-6d0d-4e30-8605-0273d99d8f44` |
| 1 | `stratus-red-team_96098076-d6cf-4d92-bae7-bb8609ababf1` |
| 1 | `stratus-red-team_97d1b5c1-b0a5-4007-8b1a-2b2e5335a38a` |
| 1 | `stratus-red-team_97fd6eb8-820d-4ec7-b7e3-364a445bf968` |
| 1 | `stratus-red-team_98d78c33-414a-4061-b85d-cff339f31bed` |
| 1 | `stratus-red-team_9aa0df80-3250-4a43-92c0-0ef77c8de23b` |
| 1 | `stratus-red-team_9b0a54f1-09a2-43f1-ac4f-7934f3e5044f` |
| 1 | `stratus-red-team_9c05bd04-c40f-4f9e-99df-d0a67d5b1a4a` |
| 1 | `stratus-red-team_9c4164af-574e-4797-9358-e60cd3457926` |
| 1 | `stratus-red-team_9db3de10-1f30-4049-ad7e-5e8ff418c839` |
| 1 | `stratus-red-team_9f0ef7fe-9bb6-49d0-9e75-455dc010f02e` |
| 1 | `stratus-red-team_9f791594-b037-441a-9f9f-fcb69042720e` |
| 1 | `stratus-red-team_9fe9c71f-7c6d-4ea2-886e-a416020a0e2a` |
| 1 | `stratus-red-team_9ffd935f-be1b-4a48-ae2a-c66cfd551944` |
| 1 | `stratus-red-team_a074803b-a631-4efe-8039-2f379b3d0cbc` |
| 1 | `stratus-red-team_a0d678e8-6752-4e21-aadc-9cdf67fad129` |
| 1 | `stratus-red-team_a11de817-bedd-44eb-ae12-e2c34fa001f0` |
| 1 | `stratus-red-team_a1269683-eeb2-4c1b-957c-0e4e8cb71fb6` |
| 1 | `stratus-red-team_a1e82bd5-6be1-4db5-8f11-d639f658fd9d` |
| 1 | `stratus-red-team_a37231c5-b2c3-4b46-95ab-0b3f71f8ce88` |
| 1 | `stratus-red-team_a37b10ad-1e09-4167-b777-b54a7e62d777` |
| 1 | `stratus-red-team_a394c779-2c48-484e-87dc-d356966dbf9d` |
| 1 | `stratus-red-team_a78b23be-af51-4788-a6d0-206129bd9939` |
| 1 | `stratus-red-team_a885c497-d932-44ae-9984-b3411adb597b` |
| 1 | `stratus-red-team_a8db1056-5b2a-4ac1-8e70-4b5a3f2e1551` |
| 1 | `stratus-red-team_a9368252-cce7-4ede-ba5d-cf9d8e69f0ca` |
| 1 | `stratus-red-team_a9633f89-3788-4c1a-8339-024da120b426` |
| 1 | `stratus-red-team_a9c2b4a8-82c7-4967-9766-9740d80775ac` |
| 1 | `stratus-red-team_aa1354d4-7167-4e85-bc8f-9d2e1eb769a4` |
| 1 | `stratus-red-team_aacb946b-5fd5-498d-9c78-57a2776c1616` |
| 1 | `stratus-red-team_abca7e96-8f7e-4ff6-a62d-9ff61620c124` |
| 1 | `stratus-red-team_abcbeccc-eac8-4ef6-9d32-3df9c481aabc` |
| 1 | `stratus-red-team_ac117c2d-354b-46bd-a4c3-2efe552ee5fb` |
| 1 | `stratus-red-team_ad09121f-8d64-4f71-9a0f-be591d3adb68` |
| 1 | `stratus-red-team_ad2a1d72-dc93-435a-b386-8dc22ec63c04` |
| 1 | `stratus-red-team_ada98121-683c-4965-b714-3967e8ff3c48` |
| 1 | `stratus-red-team_af339b8e-bbeb-48b1-a6b7-a8f4c2f06935` |
| 1 | `stratus-red-team_b0470c0a-b4ce-4c26-b080-f7a8bdac7f14` |
| 1 | `stratus-red-team_b0720d21-d70d-4bbc-867d-efaebe314581` |
| 1 | `stratus-red-team_b253bf81-cd52-4403-a443-b2b7b3f458fd` |
| 1 | `stratus-red-team_b375023e-99c4-43f4-82dc-3417f035079d` |
| 1 | `stratus-red-team_b4b5a8a0-9f1c-4f53-acc6-c5b3160aa534` |
| 1 | `stratus-red-team_b5901a3c-c215-45ba-84c5-b904e23f6371` |
| 1 | `stratus-red-team_b5c644ee-2c16-4644-9285-3c780f661fbc` |
| 1 | `stratus-red-team_b952bfea-4374-48f1-ab39-91097aac1920` |
| 1 | `stratus-red-team_bbde2f8d-4aff-4171-b1c4-64f0443ccc91` |
| 1 | `stratus-red-team_bc2f4680-e11f-40b8-9dec-11b47a37ca41` |
| 1 | `stratus-red-team_bea250d9-47de-4fe4-8287-4d27efd95156` |
| 1 | `stratus-red-team_c08b057b-449b-49b1-accc-c93acf1b3893` |
| 1 | `stratus-red-team_c1bbb527-75d1-4107-b114-ed418c1a4eca` |
| 1 | `stratus-red-team_c21381f4-8a70-4334-972d-6a8c96488679` |
| 1 | `stratus-red-team_c3559dce-711b-4844-939f-33b1e29f691d` |
| 1 | `stratus-red-team_c3581ebe-b305-4a40-adc0-107f9f167363` |
| 1 | `stratus-red-team_c37656ee-3bb1-4dee-ab76-39128223eadc` |
| 1 | `stratus-red-team_c3f17598-1f1b-48af-97a2-173add40f6fd` |
| 1 | `stratus-red-team_c7246655-7d19-4b63-80db-2d39c0e9b07f` |
| 1 | `stratus-red-team_c835447c-6518-4353-91dd-079c511a08cb` |
| 1 | `stratus-red-team_c9171d31-df04-4b0b-981c-6aafcfb9eb51` |
| 1 | `stratus-red-team_c9690d4a-f592-467e-b59d-214bcb075104` |
| 1 | `stratus-red-team_c9a01508-f96e-4096-8ff6-bdc6ae25d210` |
| 1 | `stratus-red-team_cb8802fc-5c93-4264-b5c6-8eb48d699735` |
| 1 | `stratus-red-team_cc33d6e8-785c-434d-b64b-b97b65b13f4b` |
| 1 | `stratus-red-team_ce092554-8086-4bbe-a39b-e46bb4c30c7f` |
| 1 | `stratus-red-team_ceea3052-0fa8-4801-a63a-aadb4d203534` |
| 1 | `stratus-red-team_cf05382d-3d37-4b9f-9c39-14849e458d1f` |
| 1 | `stratus-red-team_cf37647e-272b-43e7-a61d-4cb12b3ced3e` |
| 1 | `stratus-red-team_cf439d88-b4b8-4fb6-b09c-a09608ee7f69` |
| 1 | `stratus-red-team_d0761062-fdbe-4264-86be-1668fa9a3289` |
| 1 | `stratus-red-team_d0899bb4-2f36-4bba-b230-82befbe31afb` |
| 1 | `stratus-red-team_d0d82bca-5672-4a07-a3af-8974c990643c` |
| 1 | `stratus-red-team_d1a3ba2f-4d78-4ffb-b8fa-c4839175f4bc` |
| 1 | `stratus-red-team_d2d7cb74-58da-4a88-9ba2-9822afc0efd8` |
| 1 | `stratus-red-team_d2f2919f-a925-4eb1-8da3-b42098a2022d` |
| 1 | `stratus-red-team_d438d2ab-704e-4f4e-8f40-9c8ebb6754a6` |
| 1 | `stratus-red-team_d75625c6-ea43-4bbe-8bf5-a5bf285007be` |
| 1 | `stratus-red-team_d761a7b8-d599-47ce-a752-3760c7c7a346` |
| 1 | `stratus-red-team_d77bf820-aba3-40fc-b3f1-d568581d4f18` |
| 1 | `stratus-red-team_d7b4440f-9a2e-42c1-9104-5521c5e3ad0e` |
| 1 | `stratus-red-team_d867003d-78f0-4607-8ba7-0c0db3804d64` |
| 1 | `stratus-red-team_d9983fca-eb4e-4e9d-aa3b-7a87af04ed2a` |
| 1 | `stratus-red-team_da3fcbec-8a48-43fc-81a2-619def1837b2` |
| 1 | `stratus-red-team_da90a31f-8962-4c54-95f8-b536d6e8cefa` |
| 1 | `stratus-red-team_dc5bbe09-e627-4d57-964f-e3e84b8ed76d` |
| 1 | `stratus-red-team_dc947f36-da1d-4d35-8d22-9bd0689ddad8` |
| 1 | `stratus-red-team_dcddcb40-23c8-4166-8d2d-09cf1a5d0b7b` |
| 1 | `stratus-red-team_dd70bce2-e378-4889-8d14-01444624c0a4` |
| 1 | `stratus-red-team_ddfaffd5-9ec6-418a-8df5-ad8f90a1da86` |
| 1 | `stratus-red-team_dfd814fe-4bc7-4d27-9ac4-d959e7b569e8` |
| 1 | `stratus-red-team_e087610d-e803-4a76-89b6-feca9b5b522c` |
| 1 | `stratus-red-team_e08d556e-214d-44c6-896e-b977650630d1` |
| 1 | `stratus-red-team_e0f0ace2-6dcc-453f-a6dd-a9430a1569d0` |
| 1 | `stratus-red-team_e216f52c-4378-40fa-aaeb-abe49f4ae385` |
| 1 | `stratus-red-team_e2415b5f-908b-4376-994c-2ea74765dd1c` |
| 1 | `stratus-red-team_e41643e9-93f0-4b74-b36e-aaf519202a23` |
| 1 | `stratus-red-team_e443d037-a0fe-4258-8bbc-d31b4001c578` |
| 1 | `stratus-red-team_e5adfe0d-d61c-4f7a-a3ca-132f1dc8125c` |
| 1 | `stratus-red-team_e6089697-7c2d-41df-83b4-ba4ed38fbed1` |
| 1 | `stratus-red-team_e6ae90b0-38f4-4ae7-8be4-d516e09679d1` |
| 1 | `stratus-red-team_e796f630-1425-4326-b70f-c177c8c3ac15` |
| 1 | `stratus-red-team_e84479d0-76bf-40cb-b31e-7ec6e8d78142` |
| 1 | `stratus-red-team_e90f3671-e9f5-45ff-9c94-8aef8e82fb5a` |
| 1 | `stratus-red-team_e95c5fd8-5b85-4732-8c5f-c23d0f93ff0c` |
| 1 | `stratus-red-team_eb1414c6-b920-453a-a9ac-a4c62d508d77` |
| 1 | `stratus-red-team_ebe87911-2c53-49ac-9bc2-21d0a591846a` |
| 1 | `stratus-red-team_ec030274-e6c6-4236-ae11-58c891df289c` |
| 1 | `stratus-red-team_ec7aefd5-5a1e-49fb-a1a1-b1754c2616e1` |
| 1 | `stratus-red-team_edafc3f8-a0cc-4a9f-bc26-d36e91cef4f9` |
| 1 | `stratus-red-team_eddc9b76-4e38-4e9b-bedf-aaa325c9c5b1` |
| 1 | `stratus-red-team_edf44472-1f70-4dd5-b8df-b6059dd14085` |
| 1 | `stratus-red-team_ee4fd017-54fd-4ea7-937d-e121e7b49df2` |
| 1 | `stratus-red-team_ee7ab3a4-6e7b-4d60-820b-f5508c7918c1` |
| 1 | `stratus-red-team_efb2325b-72e6-492e-ac99-9022f894d12e` |
| 1 | `stratus-red-team_f0b923f2-a5d1-4067-a416-507b2ab0e24f` |
| 1 | `stratus-red-team_f16e5b28-e8d8-4125-bc2b-88af2f40501a` |
| 1 | `stratus-red-team_f172904c-40d4-4590-b29c-b7d905b3953d` |
| 1 | `stratus-red-team_f1a149f2-5e8a-42a6-8de0-940f842a73c5` |
| 1 | `stratus-red-team_f25e1604-e2ce-4061-b7e2-234b676c7849` |
| 1 | `stratus-red-team_f2d7134a-bda7-4456-8086-f952f39df3ad` |
| 1 | `stratus-red-team_f415b933-e158-4db4-ba47-a5430eadeb0b` |
| 1 | `stratus-red-team_f6422a50-0562-4108-b08e-9cf704e559a5` |
| 1 | `stratus-red-team_f6aa0f90-7b5c-446c-bad4-7164eb2796b4` |
| 1 | `stratus-red-team_f6ef9434-68f7-4bdb-b966-9242ae9d94b8` |
| 1 | `stratus-red-team_f7523a8a-e4c0-4ae3-9a15-693bcabaecd1` |
| 1 | `stratus-red-team_f81ad6d3-4d18-4436-8e5f-1f75ba62d9fe` |
| 1 | `stratus-red-team_f8c9e5a4-36c8-45da-bfce-6298b1888179` |
| 1 | `stratus-red-team_f9331c34-6de6-4642-8a15-ffa0b26f8a8b` |
| 1 | `stratus-red-team_fadca71c-58ce-4aae-8f45-d01519126bfd` |
| 1 | `stratus-red-team_fb306933-cef2-4b46-945a-951ce8001ee3` |
| 1 | `stratus-red-team_fb7e0262-69d3-4599-b0be-f94436b91abe` |
| 1 | `stratus-red-team_fe508648-07ea-41c8-b316-efd3a9dba4ee` |

### 1b. Derived category grouping

No fixed category list was assumed in advance. Categories below were derived by inspecting the actual substrings present in the 902 distinct values (full dump in 1a), in this priority order (first match wins, since some values combine multiple signatures — e.g. Terraform-provisioned resources tagged with a Stratus campaign ID):

1. Contains `Terraform/` -> **terraform**
2. Contains `aws-cli/` -> **aws_cli**
3. Contains `amazon-ssm-agent` -> **ssm_agent**
4. Contains `stratus-red-team_` (and none of the above matched) -> **stratus_direct**
5. Exact match to a bare AWS service domain (`cloudtrail.amazonaws.com`, `resource-explorer-2.amazonaws.com`, `ec2.amazonaws.com`) -> **aws_internal_service**
6. Everything else -> **other_unclassified**

| Category | Distinct raw values | Records | % of records |
|---|---|---|---|
| Terraform (infra provisioning: Stratus Red Team's Terraform-backed warmup/detonate/cleanup lifecycle) | 255 | 16815 | 51.2% |
| AWS CLI (operator/attacker-workstation and EC2-instance-native CLI calls) | 172 | 4501 | 13.7% |
| Stratus Red Team tooling (direct API calls, not via Terraform or CLI) | 471 | 4888 | 14.9% |
| AWS internal / service-linked calls (bare `*.amazonaws.com` service principal as UA) | 3 | 6173 | 18.8% |
| SSM Agent (EC2 instance's own SSM agent process, not an operator action) | 1 | 442 | 1.3% |
| Other / unclassified | 0 | 0 | 0.0% |
| **Total** | **902** | **32819** | **100.0%** |

**Classification is exhaustive: all 32819 records and all 902 distinct values are accounted for. `other_unclassified` is empty (0 distinct, 0 records) — every observed `user_agent` value matched one of the five patterns above.** No categories for console sign-in (browser UA) or bare boto3/SDK (non-CLI, non-Terraform) were created, because no values matching those patterns (`Mozilla`, `Boto3` outside an `aws-cli` string, `signin`) exist anywhere in the dataset — see checks below.

### 1c. Notable substructure found within categories

- **`terraform` splits into:** Stratus-campaign-tagged Terraform runs (8956 records, 250 distinct UAs — the embedded `stratus-red-team_<uuid>` identifies which pass provisioned the infra) vs. plain Terraform runs with no Stratus tag (7859 records, 5 distinct UAs — 5 distinct values, all differing only by `aws-sdk-go`/provider version, consistent with baseline account/session infra not tied to a specific attack pass).
- **`stratus_direct` splits into:** bracketed form `[stratus-red-team_<uuid>]` (1467 records) vs. unbracketed `stratus-red-team_<uuid>` (3421 records). Both are Stratus's own campaign-id-as-user-agent convention; the bracket appears to be an SDK formatting artifact of how the tag was passed (custom `exec-env`/UA suffix vs. full UA override), not a functionally distinct tool.
- **`aws_cli` splits into:** Windows-origin CLI calls (4295 records — the operator workstation, consistent with this project's Windows dev environment) vs. Linux CLI calls carrying an `exec-env/stratus-red-team_<uuid>` tag (206 records — CLI invoked from *inside* a compromised/simulated EC2 instance as part of a technique, e.g. credential theft or instance enumeration). This distinction (operator machine vs. EC2-instance-native origin) is not captured by any other current field and may be relevant to session-provenance features later, but no encoding decision is made here.

**Checks that came back negative (explicitly verified, not just assumed absent):** no `user_agent` value contains `Mozilla` (no browser/console-UI sign-in traffic — confirmed separately that the dataset's `ConsoleLogin` events all carry a `stratus-red-team_<uuid>` UA, i.e. simulated via API, not a real browser session); no value contains `Boto3` outside of an `aws-cli/` string (no bare non-CLI SDK usage); no value contains `signin` (no separate sign-in-service UA pattern).

---

## 2. `error_message` and success/failure signal

### 2a. Null / non-null counts

| Field | Non-null | Null | Non-null % |
|---|---|---|---|
| `error_message` | 2293 | 30526 | 6.99% |
| `error_code` | 2331 | 30488 | 7.10% |

### 2b. Other fields checked for an independent success/failure signal

`nodes_api_action.jsonl` itself only carries `error_code` and `error_message` as candidate signal fields (per the `APIAction` dataclass in `normalize.py`) — there is no stored HTTP-status or `responseElements` field in the normalized schema. To check for a signal that exists in the raw CloudTrail record but wasn't carried into the normalized schema, a stratified random sample (8 records with `error_code` or `error_message` set, 8 with neither set, seed 42) was traced back via `raw_event_ref` to the original `.json.gz` files in `ct-logs-final` and the full raw record inspected.

**All top-level fields present on the sampled raw CloudTrail records:** `additionalEventData`, `awsRegion`, `errorCode`, `errorMessage`, `eventCategory`, `eventID`, `eventName`, `eventSource`, `eventTime`, `eventType`, `eventVersion`, `managementEvent`, `readOnly`, `recipientAccountId`, `requestID`, `requestParameters`, `resources`, `responseElements`, `serviceEventDetails`, `sharedEventID`, `sourceIPAddress`, `tlsDetails`, `userAgent`, `userIdentity`

No HTTP-status-code field exists anywhere in the raw CloudTrail record — CloudTrail does not carry one; that concept applies to access logs (e.g. S3/ALB), not CloudTrail management/data events. The only candidates worth checking beyond `errorCode`/`errorMessage` were `responseElements` (the field the task specifically flagged), `eventType`, and `managementEvent`.

**`responseElements`-null-pattern check: does NOT hold.** In the sample, 0/8 failed calls had non-null `responseElements` (0 expected if null == failure) and 2/8 succeeded calls had non-null `responseElements`. `responseElements` is null for read-only calls (`DescribeInstances`, `GetRole`, etc.) regardless of success — AWS only populates it for specific mutating actions (`RunInstances`, `PutObject`, etc.) on success. It tracks the *type of API call*, not success/failure, and is not a usable independent signal. `eventType` (`AwsApiCall` / `AwsServiceEvent`) and `managementEvent` (bool) were also present but are call-classification metadata, not success/failure signals — both appear in both the failed and succeeded samples with no separating pattern.

### 2c. Correlation between `error_message` and `error_code`

| | `error_code` non-null | `error_code` null |
|---|---|---|
| **`error_message` non-null** | 2283 | 10 |
| **`error_message` null** | 48 | 30478 |

**Not a perfect correlation — divergence in both directions.** 2283 records have both fields set; 10 have `error_message` only; 48 have `error_code` only. Combined, 2341 distinct records (7.13% of the dataset) show a failure signal in at least one of the two fields — more than either field captures alone (2293 via `error_message`, 2331 via `error_code`).

**`error_message` set, `error_code` null (10 records):**

- `event_name` breakdown: {'ConsoleLogin': 10}
- `error_message` values: {'Failed authentication': 10}
- All 10 are `ConsoleLogin` failures with `error_message: "Failed authentication"`. This is a known CloudTrail behavior: failed console sign-ins record `errorMessage` but leave `errorCode` unset. `error_code` alone would silently miss all authentication failures.

**`error_code` set, `error_message` null (48 records):**

- `event_name` breakdown: {'GetCommandInvocation': 48}
- `error_code` values: {'InvocationDoesNotExist': 48}
- All 48 are `GetCommandInvocation` calls with `error_code: InvocationDoesNotExist` — SSM polling for a command result before the invocation record exists yet, an expected transient condition during the timeout-then-retry polling behavior already documented in the Phase 1 campaign data (not a new anomaly). `error_message` alone would silently miss these.

### 2d. `error_code` top values (context)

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

### 2e. Summary

`error_code` and `error_message` are the only two fields carrying a success/failure signal anywhere in the schema (normalized or raw). Neither is individually complete: `error_code` misses 10 `ConsoleLogin` authentication failures that only set `error_message`; `error_message` misses 48 `GetCommandInvocation` polling-artifact failures that only set `error_code`. A combined `(error_code IS NOT NULL) OR (error_message IS NOT NULL)` signal captures all 2341 failed calls; neither field alone does. `responseElements` was checked per the task's specific hypothesis and does not carry an independent success/failure signal — it tracks API-call type (which actions populate a response body), not outcome. No encoding decision is made here; this is the raw finding for review.
