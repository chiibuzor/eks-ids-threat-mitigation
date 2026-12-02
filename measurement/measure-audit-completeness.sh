#!/bin/bash
# Quantify how completely EKS logs pod `create` events to CloudWatch.
# Creates a known batch of pods, waits for delivery, then counts how many
# of their create events actually reached the audit log with a request body.
#
# Usage: ./measure-audit-completeness.sh [ROUND_LABEL]
# Run it 3+ times (round1, round2, round3) to show variance.

set -euo pipefail

ROUND="${1:-round1}"
NS="audit-measure"
COUNT=20
SETTLE_SECONDS=300
REGION="eu-west-1"
LOG_GROUP="/aws/eks/eks-ids-threat-mitigation/cluster"
RUN_ID="$(date -u +%H%M%S)"
PREFIX="auditprobe-${ROUND}-${RUN_ID}"

echo "=== EKS audit create-event completeness measurement: ${ROUND} (run id ${RUN_ID}) ==="
kubectl create namespace "${NS}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

WINDOW_START_EPOCH=$(date -u +%s)
echo "Creating ${COUNT} pods with prefix ${PREFIX} ..."
for i in $(seq 1 "${COUNT}"); do
  kubectl run "${PREFIX}-${i}" \
    --namespace "${NS}" \
    --image=busybox:1.36 \
    --restart=Never \
    --command -- sh -c 'sleep 600' >/dev/null 2>&1
done
echo "All ${COUNT} create requests issued at $(date -u +%H:%M:%S)."

echo "Waiting ${SETTLE_SECONDS}s for EKS -> CloudWatch audit delivery ..."
sleep "${SETTLE_SECONDS}"

START_MS=$(( (WINDOW_START_EPOCH - 60) * 1000 ))

echo "Querying CloudWatch for create events matching ${PREFIX} ..."
aws logs filter-log-events \
  --region "${REGION}" \
  --log-group-name "${LOG_GROUP}" \
  --filter-pattern "{ \$.objectRef.resource = \"pods\" && \$.verb = \"create\" }" \
  --start-time "${START_MS}" \
  --max-items 2000 \
  --query 'events[*].message' --output json > "/tmp/${PREFIX}-creates.json"

python3 - "$PREFIX" "$COUNT" "$ROUND" << 'PYEOF'
import json, sys
prefix, count, rnd = sys.argv[1], int(sys.argv[2]), sys.argv[3]
events = json.load(open(f"/tmp/{prefix}-creates.json"))
seen = {}
for m in events:
    try: e = json.loads(m)
    except: continue
    name = e.get("objectRef", {}).get("name", "")
    if name.startswith(prefix):
        seen[name] = "requestObject" in e
logged = len(seen)
with_body = sum(1 for v in seen.values() if v)
print("-" * 55)
print(f"Round:                 {rnd}")
print(f"Pods created:          {count}")
print(f"Create events logged:  {logged}  ({100*logged/count:.0f}%)")
print(f"  ...with full body:   {with_body}  ({100*with_body/count:.0f}%)")
print(f"Missing from audit:    {count - logged}")
print("-" * 55)
PYEOF

echo "Cleaning up ${PREFIX} pods ..."
kubectl delete pods -n "${NS}" -l run --field-selector "metadata.namespace=${NS}" >/dev/null 2>&1 || true
kubectl get pods -n "${NS}" -o name 2>/dev/null | grep "${PREFIX}" | xargs -r kubectl delete -n "${NS}" >/dev/null 2>&1 || true
echo "Done with ${ROUND}."
