#!/bin/bash
echo "Waiting 3 minutes for EKS audit -> CloudWatch delivery lag..."
sleep 180
START=$(( $(date -u -v-10M +%s 2>/dev/null || date -u -d '10 minutes ago' +%s) * 1000 ))

echo "=== bare pod create event in CloudWatch now? ==="
aws logs filter-log-events --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '"hostpath-escape-barepod"' \
  --start-time "$START" --query 'length(events)'

echo "=== Falco k8saudit alerts for our attacks now? ==="
kubectl logs -n falco -l app.kubernetes.io/instance=falco-k8saudit-eks -c falco --since=10m 2>/dev/null | grep -iE 'privileged|sensitive mount|hostpath-escape'
echo "(empty above = still no detection)"
