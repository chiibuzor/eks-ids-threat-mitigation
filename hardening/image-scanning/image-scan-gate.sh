#!/bin/bash
# Part 3: Scan-result-driven deployment gate.
# Blocks deployment of an ECR image if Amazon Inspector found CRITICAL CVEs.
# This is the severity-aware half of the image-scanning control: Part 2
# (Kyverno) blocks by registry source; this gate blocks by ACTUAL findings.
#
# Usage: ./image-scan-gate.sh <repo-name> <image-tag>
# Exit 0 = safe to deploy; Exit 1 = blocked (CRITICAL CVEs present).

set -euo pipefail
REPO="${1:-eks-ids/vulnerable-nginx}"
TAG="${2:-1.18}"
REGION="eu-west-1"

echo "[gate] Querying Amazon Inspector for CRITICAL findings on ${REPO}:${TAG} ..."

CRITICAL_COUNT=$(aws inspector2 list-findings \
  --region "${REGION}" \
  --filter-criteria "{\"ecrImageRepositoryName\":[{\"comparison\":\"EQUALS\",\"value\":\"${REPO}\"}],\"severity\":[{\"comparison\":\"EQUALS\",\"value\":\"CRITICAL\"}]}" \
  --query 'length(findings)' --output text)

echo "[gate] CRITICAL findings: ${CRITICAL_COUNT}"

if [ "${CRITICAL_COUNT}" != "0" ] && [ "${CRITICAL_COUNT}" != "None" ]; then
  echo "[gate] BLOCKED: ${CRITICAL_COUNT} CRITICAL vulnerabilities found. Deployment refused."
  exit 1
else
  echo "[gate] PASSED: no CRITICAL vulnerabilities. Safe to deploy."
  exit 0
fi
