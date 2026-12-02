#!/bin/bash
# Check what the k8saudit-eks plugin actually PARSES from the create event,
# vs what we confirmed is in the raw CloudWatch JSON. If the plugin's
# ka.req.pod.* fields are empty while the raw JSON has the data, the bug is
# in the EKS plugin's field extraction - which is the precise, documentable
# root cause and the thing the custom rule must work around.

POD=$(kubectl get pod -n falco -l app.kubernetes.io/instance=falco-k8saudit-eks -o name | head -1 | cut -d/ -f2)
echo "Falco pod: $POD"
echo ""
echo "=== Does the loaded ruleset actually CONTAIN the privileged/sensitive rules, and are they enabled (not tagged out)? ==="
kubectl exec -n falco "$POD" -c falco -- sh -c 'grep -nE "rule: (Create Privileged Pod|Create Sensitive Mount Pod)" /etc/falco/k8s_audit_rules.yaml' 2>/dev/null
echo ""
echo "=== Are these rules in an enabled state at runtime? Check Falco's rule-load summary ==="
kubectl logs -n falco "$POD" -c falco 2>/dev/null | grep -iE 'rules? loaded|Loading rules|disabled|warning.*rule' | head -20
echo ""
echo "=== CRITICAL: did Falco load the rule file at all, or just the plugin? Show the exact rules_file lines it read ==="
kubectl exec -n falco "$POD" -c falco -- sh -c 'ls -la /etc/falco/ && echo "---rules.d---" && ls -la /etc/falco/rules.d/ 2>/dev/null' 2>/dev/null
