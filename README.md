# EKS Intrusion Detection & Threat Mitigation — Manifests

Supporting manifests, rules, attack scenarios and measurement scripts for the MSc
dissertation *Intrusion Detection and Threat Mitigation in Containerised Cloud
Environments* (National College of Ireland). The study evaluates runtime and
audit-based detection on a real, deliberately misconfigured Amazon EKS cluster
against twenty MITRE ATT&CK for Containers scenarios, then measures the effect of
four hardening controls.

- **Cluster:** `eks-ids-threat-mitigation` — EKS, Kubernetes 1.34, 3× m5.large (spot), `eu-west-1`, isolated AWS account.
- **Detection layers:** Falco default rules, a custom Falco rule set (syscall/eBPF), the EKS audit log via the `k8saudit-eks` plugin, and AWS-native (GuardDuty + CloudTrail).

> **Ethics / isolation:** this cluster runs in a dedicated, isolated AWS account
> with no VPC peering, Transit Gateway or VPN attachments, per the CA2 ethics
> declaration. The attack manifests here are for use only against that isolated
> research cluster.

## Layout

```
cluster/              eksctl ClusterConfig for the testbed
detection/
  falco/
    custom-rules/     custom Falco syscall rules (the contribution)
    k8saudit-eks/     Falco k8saudit-eks plugin values + audit policy
  guardduty/          GuardDuty agent DaemonSet (as deployed by the EKS add-on)
  cloudtrail/         CloudTrail + CloudWatch audit-log setup scripts
misconfigs/           the intentional misconfigurations + their MITRE mapping
attacks/              attack manifests (hostPath escape, reverse shell, lateral movement)
hardening/
  image-scanning/     ECR + Inspector + Kyverno image-scan pipeline (CodeBuild)
measurement/          detection-measurement and audit-completeness scripts
  probes/             diagnostic probes used while developing the rules
```

## How it fits together

1. **Provision** the cluster: `eksctl create cluster -f cluster/eks-cluster.yaml`
2. **Apply** the misconfigurations in `misconfigs/` (see `misconfiguration-mapping.md` for the MITRE mapping), then verify the baseline with `kube-bench` against the CIS EKS Benchmark.
3. **Install** the detection stack: Falco (modern eBPF) with the rules in `detection/falco/custom-rules/`, the `k8saudit-eks` plugin from `detection/falco/k8saudit-eks/`, and GuardDuty EKS Protection + CloudTrail (`detection/cloudtrail/`).
4. **Run** the attacks in `attacks/` (and the Stratus Red Team native techniques), restoring to baseline between runs.
5. **Measure** detection across the four layers with the scripts in `measurement/`.
6. **Harden**: apply Pod Security Admission, RBAC scoping, the image-scanning pipeline in `hardening/`, and a default-deny network policy; re-run the suite and compare.

## Notes

- The **complete custom rule set** evaluated in the dissertation contains more rules
  than the two hostPath variants checked in here under `detection/falco/custom-rules/`.
  Drop the consolidated ruleset file into that directory before publishing the final
  version so the repo matches the report.
- The GuardDuty agent was deployed by the **EKS-managed GuardDuty add-on**; the
  DaemonSet YAML here is a captured snapshot of what the add-on deployed.
- Tool versions (Falco, Stratus Red Team, Kyverno, kube-bench) are recorded in the
  dissertation's configuration manual.
- Scripts reference the AWS account ID and `eu-west-1` region used for the study;
  change these to your own before running anything.
