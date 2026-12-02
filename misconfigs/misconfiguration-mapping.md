# Phase 1: Attack Surface Mapping
## Misconfiguration → MITRE ATT&CK for Containers → CVE mapping

All seven misconfigurations follow Shamim et al. (2020), applied to the
`eks-ids-threat-mitigation` cluster. Namespace layout (`default`, `vulnerable`,
`secure`) mirrors Keshava et al. (2025) Section IV.B.2 for direct comparability
with the baseline paper's testbed structure.

| # | Misconfiguration | Manifest | MITRE Technique | Tactic | CVE |
|---|---|---|---|---|---|
| 1 | Auto-mounted default service account tokens | `01-serviceaccount-token-automount.yaml` | T1552.007 – Unsecured Credentials: Container API | Credential Access (TA0006) | None (CIS Benchmark 5.1.5/5.1.6 config gap) |
| 2 | Over-permissioned ClusterRoleBindings | `02-clusterrolebinding-overpermissioned.yaml` | T1098 – Account Manipulation | Persistence/Privilege Escalation (TA0003/TA0004) | None (RBAC scoping choice, not a bug) |
| 3 | No Pod Security Admission policy | `00-namespaces.yaml` (no enforce label on `vulnerable` ns) | T1611 – Escape to Host | Privilege Escalation (TA0004) | CVE-2024-21626 (runc container escape) — blocked once PSA Restricted is applied in Phase 4 |
| 4 | Permissive default network policy (allow-all) | `03-network-policy-allow-all.yaml` | T1046 – Network Service Discovery | Discovery (TA0007) | None (segmentation absence, not a vulnerability) |
| 5 | Unauthenticated Kubernetes dashboard | `04-dashboard-insecure.yaml` | T1133 – External Remote Services | Initial Access (TA0001) | None (exposure/auth config gap) |
| 6 | Unscanned images from public registry | `05-vulnerable-image-deployment.yaml` | T1195.002 – Compromise Software Supply Chain | Initial Access (TA0001) | Variable by image/tag — record actual finding via `trivy image` or ECR scan at experiment time |
| 7 | etcd Secrets stored without encryption at rest | No manifest — EKS-managed control plane default | T1552.001 – Unsecured Credentials: Credentials In Files | Credential Access (TA0006) | None (KMS envelope encryption simply not enabled — confirm via `aws eks describe-cluster --query "cluster.encryptionConfig"` returning empty) |

## Notes for the methodology write-up

Five of the seven misconfigurations have **no associated CVE** — they are
configuration defaults, not software vulnerabilities. This is not a gap in
the mapping; it is itself a finding directly consistent with Keshava et al.'s
own result (Section IV, "Security Implications"): *"every successful attack...
exploited a misconfiguration rather than an unpatched software vulnerability."*
Worth stating explicitly in your Phase 1 write-up rather than leaving implicit.

Only #3 (no PSA) and #6 (unscanned images) connect to real CVEs, and in both
cases the CVE is *enabled by* the misconfiguration rather than *being* the
misconfiguration — PSA-Restricted blocks the CVE-2024-21626 exploitation path
without patching runc itself; image scanning catches whatever CVE happens to
ship in a given base image without fixing the supply-chain gap that let it in.

## Verification step (do this before Phase 2 begins)

Run `kube-bench` against the cluster once all seven manifests are applied, to
confirm the misconfigured baseline is actually in place — this is the exact
checkpoint your CA2 Gantt chart specifies at the end of the preparation phase.

```bash
kubectl apply -f 00-namespaces.yaml
kubectl apply -f 01-serviceaccount-token-automount.yaml
kubectl apply -f 02-clusterrolebinding-overpermissioned.yaml
kubectl apply -f 03-network-policy-allow-all.yaml
kubectl apply -f https://raw.githubusercontent.com/kubernetes/dashboard/v2.7.0/aio/deploy/recommended.yaml
kubectl apply -f 04-dashboard-insecure.yaml
kubectl apply -f 05-vulnerable-image-deployment.yaml

# Run kube-bench as a Job against the cluster
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job-eks.yaml
kubectl logs job/kube-bench
```
