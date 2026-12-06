#!/bin/bash
# usage: ./run-attacks.sh <label> <round>
LABEL=$1; ROUND=$2
OUT=~/results/${LABEL}-round${ROUND}.txt
cd ~/eks-ids-threat-mitigation/attacks
: > $OUT
for f in hostpath-escape-barepod reverse-shell-attack env-exfil-attack host-persist-attack binary-implant-attack net-scan-attack hostpid-attack log-tamper-attack; do
  NAME=$(kubectl apply -f $f.yaml -o name | head -1 | sed 's#.*/##')
  T0=$(date -u +%FT%TZ)
  sleep 45
  LOGS=$(for p in $(kubectl -n falco get pods -l app.kubernetes.io/name=falco -o name); do kubectl -n falco logs $p -c falco --since=120s --tail=-1; done | grep "$NAME")
  STARTUP=$(echo "$LOGS" | grep -c "proc_exe=mount proc_sname=runc")
  ATTACK=$(echo "$LOGS" | grep -v "proc_exe=mount proc_sname=runc" | grep -c .)
  PHASE=$(kubectl -n vulnerable get pod $NAME -o jsonpath='{.status.phase}' 2>/dev/null)
  echo "== $f | pod=$NAME | start=$T0 | phase=$PHASE | startup-alerts=$STARTUP | attack-alerts=$ATTACK" | tee -a $OUT
  echo "$LOGS" | grep -v "proc_exe=mount proc_sname=runc" | sed -E 's/^[0-9:.]+: //' | cut -c1-110 | sort | uniq -c | sort -rn | head -6 | tee -a $OUT
  echo "-- pod log (evidence the attack ran):" >> $OUT
  kubectl -n vulnerable logs $NAME --tail=4 >> $OUT 2>&1
  kubectl delete -f $f.yaml --wait=true --grace-period=0 --force >/dev/null 2>&1
  sleep 15
done
