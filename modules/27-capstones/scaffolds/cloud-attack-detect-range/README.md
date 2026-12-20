# Scaffold: Capstone C, cloud attack-and-detect range

Spec: [`../../README.md`](../../README.md#capstone-c-cloud-attack-and-detect-range).

**Cost and safety warning.** This capstone creates real cloud resources. Use a **dedicated sandbox
account** in an AWS Organization, with billing alarms (see `00-setup/README.md`), and run `terraform
destroy` when you're done. Stratus Red Team detonates *real* attack techniques. Only point it at accounts
you own.

```
cloud-attack-detect-range/
├── terraform/           # the range: logging pipeline + deliberately weak resources
│   ├── main.tf          #   CloudTrail (org or account), log bucket, a "victim" workload, IAM weak spots
│   ├── variables.tf
│   └── outputs.tf
├── attacks/             # which Stratus Red Team techniques you detonate, and custom ones
│   └── README.md
├── detections/
│   ├── sigma/           # one Sigma rule per technique (+ metadata: ATT&CK id, Stratus id, FP notes)
│   └── tests/           # recorded true-positive and benign events per rule (offline unit tests)
├── ci/
│   └── detections-pipeline.yml   # CI: lint rules -> offline tests -> (nightly) live detonate & assert
└── docs/                # architecture, coverage matrix, runbooks per detection
```

## Two test loops (you need both)

1. **Offline (every PR, free, seconds):** each Sigma rule is converted (pySigma) to your backend's query
   (or evaluated by a small local matcher) and run against recorded events in `detections/tests/`. True
   positives must match and benign events must not.
2. **Live (nightly or on demand, costs cents):** `terraform apply` → `stratus detonate <technique>` → wait for
   CloudTrail delivery (minutes) → query the log store (Athena/CloudWatch Logs Insights/OpenSearch/your SIEM)
   with each converted rule → assert at least one hit with the detonation's correlation marker →
   `stratus cleanup` → `terraform destroy` (or keep the range and only clean up the techniques).
