#!/bin/bash
# Pull the raw create event for the barepod and check the exact fields the
# k8saudit rules match on.
START=$(( $(date -u -v-15M +%s 2>/dev/null || date -u -d '15 minutes ago' +%s) * 1000 ))

aws logs filter-log-events --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '{ $.objectRef.resource = "pods" && $.verb = "create" }' \
  --start-time "$START" --max-items 200 \
  --query 'events[*].message' --output json > /tmp/rm.json

python3 << 'PYEOF'
import json
evs=json.load(open("/tmp/rm.json"))
target=None
for m in evs:
    try: e=json.loads(m)
    except: continue
    if e.get("objectRef",{}).get("name","").startswith("hostpath-escape-barepod"):
        target=e; break

if not target:
    print("barepod create event NOT found in CloudWatch yet (last 15 min).")
    print(f"(scanned {len(evs)} create events)")
else:
    print("FOUND barepod create event. Checking rule-relevant fields:")
    print("-"*55)
    ro = target.get("requestObject",{})
    spec = ro.get("spec",{})
    conts = spec.get("containers",[])
    vols  = spec.get("volumes",[])
    print("level:", target.get("level"))
    print("verb:", target.get("verb"), "| stage:", target.get("stage"))
    print("objectRef.resource:", target.get("objectRef",{}).get("resource"))
    print("container[0].securityContext:", conts[0].get("securityContext") if conts else "NO CONTAINERS")
    print("volumes:", json.dumps(vols))
    hostpaths = [v.get("hostPath",{}).get("path") for v in vols if "hostPath" in v]
    print("hostPath paths found:", hostpaths)
    print("-"*55)
    print("Rule 'Create Sensitive Mount Pod' matches if a hostPath path is in:")
    print("  /proc, /var/run/docker.sock, /, /etc, /root, ... etc")
    print("=> '/' present?", "/" in hostpaths)
    print("Rule 'Create Privileged Pod' matches if any container privileged=true")
    priv = conts[0].get("securityContext",{}).get("privileged") if conts else None
    print("=> privileged?", priv)
PYEOF
