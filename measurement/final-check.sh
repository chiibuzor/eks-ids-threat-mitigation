#!/bin/bash
echo "=== Is the bare pod actually running right now? ==="
kubectl get pod hostpath-escape-barepod -n vulnerable -o wide 2>&1

echo ""
echo "=== ANY audit event (any verb) mentioning the bare pod in last 20 min? ==="
START=$(( $(date -u -v-20M +%s 2>/dev/null || date -u -d '20 minutes ago' +%s) * 1000 ))
aws logs filter-log-events --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '"hostpath-escape-barepod"' \
  --start-time "$START" --query 'length(events)' --output text

echo ""
echo "=== Total pod-create events cluster-wide in last 20 min (sanity: is ANYTHING being logged?) ==="
aws logs filter-log-events --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '{ $.objectRef.resource = "pods" && $.verb = "create" }' \
  --start-time "$START" --query 'length(events)' --output text
