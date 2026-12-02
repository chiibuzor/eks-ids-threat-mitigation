#!/bin/bash
START=$(( $(date -u -v-60M +%s 2>/dev/null || date -u -d '60 minutes ago' +%s) * 1000 ))

echo "=== All pod events in last 60 min: breakdown by verb + audit level ==="
aws logs filter-log-events --region eu-west-1 \
  --log-group-name /aws/eks/eks-ids-threat-mitigation/cluster \
  --filter-pattern '{ $.objectRef.resource = "pods" }' \
  --start-time "$START" \
  --max-items 400 \
  --query 'events[*].message' --output json > /tmp/allpods.json

python3 -c '
import json, collections
evs=json.load(open("/tmp/allpods.json"))
print("total pod events sampled:", len(evs))
c=collections.Counter()
creates_with_body=0
creates_total=0
for m in evs:
    try: e=json.loads(m)
    except: continue
    verb=e.get("verb","?"); lvl=e.get("level","?")
    c[(verb,lvl)]+=1
    if verb=="create":
        creates_total+=1
        if "requestObject" in e: creates_with_body+=1
print("\nverb / level breakdown:")
for (v,l),n in sorted(c.items(), key=lambda x:-x[1]):
    print(f"  {v:10s} {l:16s} {n}")
print(f"\ncreate events: {creates_total}, of which WITH requestObject: {creates_with_body}")
'
