# Network policy enforcement test (4 Dec 2026)

Two pods in namespace `vulnerable`: `netpol-client` (busybox) and `netpol-target` (nginx-unprivileged, port 8080, IP 10.42.143.149).
Probe: `kubectl -n vulnerable exec netpol-client -- nc -z -w 3 10.42.143.149 8080` (exit 0 = reached).

| State | Time (UTC) | Policies present | Enforcement | Probe |
|---|---|---|---|---|
| A | 20:07:10 | default-deny + allow-all | off | reached |
| B | 20:07:27 | default-deny only | off | reached |
| C | 20:07:43 | none | off | reached |
| D | 20:37:03 | default-deny only | on | blocked (exit 1) |
| E | 20:37:30 | default-deny + allow-all | on | reached |
| F | 20:37:52 | none | on | reached |

Before: node agent arg `--enable-network-policy=false`, vpc-cni add-on v1.22.4-eksbuild.14, network policy agent v1.4.0-eksbuild.4, add-on configuration unset.
Enabled with: `aws eks update-addon --cluster-name eks-ids-threat-mitigation --addon-name vpc-cni --region eu-west-1 --configuration-values '{"enableNetworkPolicy":"true"}' --resolve-conflicts PRESERVE`
One aws-node pod crash-looped (MissingIAMPermissions: ec2:DescribeNetworkInterfaces) until `AmazonEKS_CNI_Policy` was attached to the node role.
The `allow-all-ingress-egress` policy had been in the namespace for 12 days before the test.
