#!/bin/bash
for r in 1 2 3; do
  kubectl apply -f ~/eks-ids-threat-mitigation/attacks/reverse-shell-attack.yaml >/dev/null
  sleep 45
  for p in $(kubectl -n falco get pods -l app.kubernetes.io/name=falco -o name); do kubectl -n falco logs $p -c falco --since=90s --tail=-1; done > ~/results/rs-round$r.raw
  P=$(grep -c "pod=reverse-shell-attack" ~/results/rs-round$r.raw)
  C=$(grep "pod=reverse-shell-attack" ~/results/rs-round$r.raw | grep -c "\[CUSTOM\]")
  D=$(grep "pod=reverse-shell-attack" ~/results/rs-round$r.raw | grep -v "\[CUSTOM\]" | grep -vc "proc_exe=mount")
  S=$(grep -c "nc 10.42.0.1 4444" ~/results/rs-round$r.raw)
  echo "round $r: alerts naming pod=$P custom=$C default-not-startup=$D unattributed-signature=$S" | tee -a ~/results/rs-summary.txt
  kubectl delete -f ~/eks-ids-threat-mitigation/attacks/reverse-shell-attack.yaml --grace-period=0 --force >/dev/null 2>&1
  sleep 20
done
