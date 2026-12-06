# Self-managed comparison cluster (kind)

Repeat of part of the EKS experiment on a single Ubuntu 26.04 EC2 VM (4 vCPU, 7 GB, kernel 7.0.0-1021-aws),
Docker 29.1.3, kind v0.30.0, Kubernetes 1.34.0 (1 control-plane + 2 workers), Calico v3.30.3.
Falco 0.45.2 (Helm chart 9.2.2, modern eBPF); custom rules = deployed-custom-syscall.yaml exported from EKS (7 rules).
Audit events go to a second Falco instance (k8saudit plugin) by webhook. Stratus Red Team v2.37.0.
The host needed fs.inotify.max_user_instances=1280 and fs.inotify.max_user_watches=655360 for Falco to start.

- config/    kind cluster config, audit policy, audit webhook, Falco audit values
- scripts/   run-attacks.sh (8 manifests, 3 rounds), run-rs.sh (reverse shell, raw logs), run-stratus.sh (8 techniques)
- results/   per-round outputs: default-round*.txt, custom-round*.txt, rs-round*.raw, stratus-round*.txt, netpol-kind.txt, fpr-*

Counting rules: an alert counts only if it names the attack pod and is not the container-start alert
("Executing binary not part of base image", proc_exe=mount, fired by the runtime on every pod start, including a benign control).
Not repeated: scenarios 7, 15, 17, 18, 19 (15 and 17 exist only on EKS). The dashboard manifest was not applied (namespace missing), as on EKS.
Known differences from EKS: OS/kernel, CNI (Calico), audit policy and delivery (webhook), no GuardDuty.
Findings that differ: reverse-shell attribution lost under the process storm; hostPath rule fires on Falco's own pods (~118/min); stock audit rules alert on 4 of 8 Stratus techniques.
