#!/bin/bash
# Usage: ./check-detection.sh "<grep-pattern>" "<pod-name-fragment>"
# Checks Falco default + custom rules for a detection signature after an attack.
# Example: ./check-detection.sh "secret|dump" "stratus"

PATTERN="${1:-CUSTOM}"
echo "=== Ground truth time (UTC) ==="
date -u +"%Y-%m-%dT%H:%M:%SZ"
echo ""
echo "=== Falco (default + custom) alerts matching: $PATTERN ==="
kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --since=3m --tail=-1 2>/dev/null \
  | grep -iE "$PATTERN" | tail -15
echo ""
echo "=== Custom rule hits [CUSTOM] ==="
kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --since=3m --tail=-1 2>/dev/null \
  | grep -iE "CUSTOM" | tail -10
echo ""
echo "=== (check GuardDuty separately: aws guardduty list-findings --detector-id f0d101a21e48bf03fb626d02933c0c2f --region eu-west-1) ==="
