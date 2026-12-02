#!/bin/bash
# Isolate WHY the earlier attack-pod create events went missing while plain
# pods log at 100%. Runs three pod types with identical settle window:
#   A) plain pod            (control - expect 100%)
#   B) privileged+hostPath  (the attack CONTENT variable)
#   C) Deployment-wrapped   (the creation-PATH / controller-chain variable)
# Whichever drops below 100% is the real finding.

set -euo pipefail
NS="audit-compare"
N=15
SETTLE_SECONDS=300
REGION="eu-west-1"
LOG_GROUP="/aws/eks/eks-ids-threat-mitigation/cluster"
RUN="$(date -u +%H%M%S)"

kubectl create namespace "${NS}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
WINDOW_START=$(( $(date -u +%s) - 60 ))

echo "=== Pod-type audit-logging comparison (run ${RUN}, n=${N} each) ==="

# --- A) plain pods ---
PA="cmp-plain-${RUN}"
echo "Creating ${N} PLAIN pods (${PA}) ..."
for i in $(seq 1 $N); do
  kubectl run "${PA}-${i}" -n "${NS}" --image=busybox:1.36 --restart=Never \
    --command -- sh -c 'sleep 600' >/dev/null 2>&1
done

# --- B) privileged + hostPath pods ---
PB="cmp-priv-${RUN}"
echo "Creating ${N} PRIVILEGED+hostPath pods (${PB}) ..."
for i in $(seq 1 $N); do
  cat <<POD | kubectl apply -f - >/dev/null 2>&1
apiVersion: v1
kind: Pod
metadata:
  name: ${PB}-${i}
  namespace: ${NS}
spec:
  containers:
  - name: c
    image: busybox:1.36
    securityContext: { privileged: true }
    command: ["sh","-c","sleep 600"]
    volumeMounts: [{ name: h, mountPath: /host }]
  volumes:
  - name: h
    hostPath: { path: /, type: Directory }
POD
done

# --- C) Deployment-wrapped pods (controller-chain creation) ---
PC="cmp-deploy-${RUN}"
echo "Creating ${N} DEPLOYMENT-wrapped pods (${PC}) ..."
for i in $(seq 1 $N); do
  kubectl create deployment "${PC}-${i}" -n "${NS}" \
    --image=busybox:1.36 -- sh -c 'sleep 600' >/dev/null 2>&1
done

echo "All created at $(date -u +%H:%M:%S). Waiting ${SETTLE_SECONDS}s for delivery ..."
sleep "${SETTLE_SECONDS}"

START_MS=$(( WINDOW_START * 1000 ))
aws logs filter-log-events --region "${REGION}" --log-group-name "${LOG_GROUP}" \
  --filter-pattern "{ \$.objectRef.resource = \"pods\" && \$.verb = \"create\" }" \
  --start-time "${START_MS}" --max-items 3000 \
  --query 'events[*].message' --output json > "/tmp/cmp-${RUN}.json"

python3 - "$PA" "$PB" "$PC" "$N" "$RUN" << 'PYEOF'
import json, sys
pa, pb, pc, n, run = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
events = json.load(open(f"/tmp/cmp-{run}.json"))
def tally(prefix):
    seen={}
    for m in events:
        try: e=json.loads(m)
        except: continue
        name=e.get("objectRef",{}).get("name","")
        if name.startswith(prefix):
            seen[name]="requestObject" in e
    return len(seen), sum(1 for v in seen.values() if v)
print("="*60)
for label, pfx in [("A) plain", pa), ("B) privileged+hostPath", pb), ("C) deployment-wrapped", pc)]:
    logged, body = tally(pfx)
    print(f"{label:28s} logged {logged:2d}/{n} ({100*logged//n:3d}%)  with-body {body:2d}/{n}")
print("="*60)
print("Note: C) deployment pods have generated names; matching on the")
print("deployment-name prefix catches the ReplicaSet-created pods.")
PYEOF

echo "Cleaning up ..."
kubectl delete namespace "${NS}" --wait=false >/dev/null 2>&1 || true
echo "Done."
