#!/bin/bash
echo "=== 1. Is the bare pod's create event in CloudWatch with requestObject? ==="
START=$(( $(date -u -v-5M +%s 2>/dev/null || date -u -d '5 minutes ago' +%s) * 1000 ))
aws logs filter-log-events \
  --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '"hostpath-escape-barepod"' \
  --start-time "$START" \
  --query 'events[*].message' --output json > /tmp/bare.json
python3 -c '
import json
evs=json.load(open("/tmp/bare.json"))
print("events mentioning barepod:", len(evs))
for m in evs:
    e=json.loads(m)
    if e.get("objectRef",{}).get("resource")=="pods" and e.get("verb")=="create":
        print("  CREATE event -> level:", e["level"], "| has requestObject:", "requestObject" in e, "| privileged:",
              e.get("requestObject",{}).get("spec",{}).get("containers",[{}])[0].get("securityContext",{}).get("privileged"))
'

echo ""
echo "=== 2. What is the k8saudit-eks plugin actually logging? (startup + errors) ==="
kubectl logs -n falco -l app.kubernetes.io/instance=falco-k8saudit-eks -c falco --since=10m 2>/dev/null | grep -iE 'plugin|k8saudit|cloudwatch|error|source|loaded|rule' | head -30
