#!/bin/bash
R=$1; OUT=~/results/stratus-round$R.txt; : > $OUT
for t in k8s.privilege-escalation.hostpath-volume k8s.credential-access.steal-serviceaccount-token k8s.credential-access.dump-secrets k8s.persistence.create-token k8s.privilege-escalation.privileged-pod k8s.privilege-escalation.nodes-proxy k8s.persistence.create-client-certificate k8s.persistence.create-admin-clusterrole; do
  stratus warmup $t >/dev/null 2>&1
  sleep 5
  T0=$(date -u +%T)
  ERR=$(stratus detonate $t 2>&1); EX=$?
  sleep 25
  LOGS=$(kubectl -n falco logs deploy/falco-audit -c falco --since=120s --tail=-1 2>/dev/null | awk -v t="$T0" '$1 >= t' | grep -i stratus)
  HI=$(echo "$LOGS" | grep -E ": (Notice|Warning|Error|Critical|Alert|Emergency) " | grep -vc "Disallowed namespace created")
  INFO=$(echo "$LOGS" | grep -c ": Informational ")
  echo "== $t | detonate-exit=$EX | after=$T0 | rule-alerts(Notice+)=$HI | informational=$INFO" | tee -a $OUT
  [ $EX -ne 0 ] && echo "$ERR" | tail -3 | tee -a $OUT
  echo "$LOGS" | grep -E ": (Notice|Warning|Error|Critical) " | grep -v "Disallowed namespace created" | sed -E 's/^[0-9:.]+: //; s/ \(.*//' | sort | uniq -c | sort -rn | head -5 | tee -a $OUT
  stratus cleanup $t >/dev/null 2>&1
done
