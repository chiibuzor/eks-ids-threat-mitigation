#!/bin/bash
START=$(( $(date -u -v-90M +%s 2>/dev/null || date -u -d '90 minutes ago' +%s) * 1000 ))

echo "=== All pod CREATE events in last 90 min: level + size + has body + privileged flag ==="
aws logs filter-log-events --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '{ $.objectRef.resource = "pods" && $.verb = "create" }' \
  --start-time "$START" \
  --max-items 50 \
  --query 'events[*].message' --output json > /tmp/creates.json

python3 -c '
import json
evs=json.load(open("/tmp/creates.json"))
print(f"total create events: {len(evs)}\n")
for m in evs:
    e=json.loads(m)
    name=e.get("objectRef",{}).get("name","?")
    lvl=e.get("level","?")
    size=len(m)
    hasbody="requestObject" in e
    priv=None
    if hasbody:
        try:
            priv=e["requestObject"]["spec"]["containers"][0].get("securityContext",{}).get("privileged")
        except: priv="n/a"
    print(f"  {name[:45]:45s} level={lvl:16s} size={size:6d}B body={hasbody} priv={priv}")
'
