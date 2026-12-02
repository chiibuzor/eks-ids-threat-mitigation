#!/bin/bash
POD=$(kubectl get pod -n falco -l app.kubernetes.io/instance=falco-k8saudit-eks -o name | head -1 | cut -d/ -f2)
echo "Falco pod: $POD"
echo ""
echo "=== 1. Did the rules actually load? (startup lines: rules loaded, plugin, source) ==="
kubectl logs -n falco "$POD" -c falco 2>/dev/null | grep -iE 'Loading rules|Loaded event sources|Opening|plugin|k8saudit|rule file|Enabled event' | head -20
echo ""
echo "=== 2. Is 'Create Privileged Pod' / 'Create Sensitive Mount Pod' among loaded rules? ==="
echo "    (checking if rules are even present in the container)"
kubectl exec -n falco "$POD" -c falco 2>/dev/null -- sh -c 'cat /etc/falco/k8s_audit_rules.yaml 2>/dev/null | grep -c "rule:"' | xargs -I{} echo "    rules found in k8s_audit_rules.yaml: {}"
echo ""
echo "=== 3. What IS firing? (sample any recent alerts to prove the pipeline produces output) ==="
kubectl logs -n falco "$POD" -c falco --since=5m 2>/dev/null | grep -iE 'Warning|Notice|Critical' | tail -5
echo ""
echo "=== 4. Most recent timestamp in the k8saudit event stream vs now ==="
echo "    now (UTC): $(date -u +%H:%M:%S)"
kubectl logs -n falco "$POD" -c falco --since=5m 2>/dev/null | grep -oE '^[0-9]{2}:[0-9]{2}:[0-9]{2}' | tail -1 | xargs -I{} echo "    latest event processed: {}"
