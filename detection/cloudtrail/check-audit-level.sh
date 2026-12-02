#!/bin/bash
START=$(( $(date -u -v-30M +%s 2>/dev/null || date -u -d '30 minutes ago' +%s) * 1000 ))

aws logs filter-log-events \
  --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '{ $.objectRef.resource = "pods" && $.verb = "create" }' \
  --start-time "$START" \
  --query 'events[*].message' \
  --output json > /tmp/pod-create-events.json

python3 << 'PYEOF'
import json
with open('/tmp/pod-create-events.json') as f:
    events = json.load(f)   # this is a JSON list of message strings
print(f"Total pod-create events found: {len(events)}")
print("-" * 60)
for msg in events:
    e = json.loads(msg)
    print("level:", e.get("level"),
          "| has requestObject:", "requestObject" in e,
          "| name:", e.get("objectRef", {}).get("name", "?"),
          "| user:", e.get("user", {}).get("username", "?")[:45])
PYEOF
