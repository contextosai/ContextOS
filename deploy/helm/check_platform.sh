#!/usr/bin/env bash
# Chart regression checks. Run from the repository root.
set -euo pipefail
chart=deploy/helm/contextosd
platform=(--set tower.enabled=true --set image.tag=platform-test --set-file tower.config=deploy/towerd.platform.toml)
cmp deploy/alerts/tower-rules.yaml "$chart/files/tower-rules.yaml"
helm lint "$chart" "${platform[@]}"
base="$(helm template platform "$chart")"
if grep -q towerd <<<"$base"; then echo 'gateway-only release contains Tower' >&2; exit 1; fi
refuse() {
  if helm template platform "$chart" "$@" >/dev/null 2>&1; then
    echo "Unexpectedly rendered $*" >&2
    exit 1
  fi
}
refuse --set tower.enabled=true --set image.tag=platform-test
refuse --set tower.enabled=true --set-file tower.config=deploy/towerd.platform.toml
refuse "${platform[@]}" --set tower.secretName=contextosd
refuse "${platform[@]}" --set tower.replicaCount=1
refuse "${platform[@]}" --set tower.ingress.enabled=true
refuse "${platform[@]}" --set tower.ingress.enabled=true --set tower.ingress.host=tower.example.com \
  --set-json 'tower.ingressFrom=[{"podSelector":{}}]'
rendered="$(helm template platform "$chart" "${platform[@]}" --show-only templates/tower.yaml \
  --set tower.ingress.enabled=true --set tower.ingress.host=tower.example.com --set tower.ingress.tlsSecretName=tower-cert \
  --set-json 'tower.ingressFrom=[{"podSelector":{"matchLabels":{"app":"ingress"}}}]' \
  --set-json 'tower.egressTo=[{"ports":[{"port":443}]}]' \
  --set serviceMonitor.enabled=true --set prometheusRule.enabled=true)"
for expected in 'kind: PodDisruptionBudget' 'kind: NetworkPolicy' 'kind: ServiceMonitor' \
  'alert: TowerRemediationOverdue' 'command: ["/usr/local/bin/towerd"]' '--platform-config' \
  'automountServiceAccountToken: false' 'readOnlyRootFilesystem: true' 'secretRef: { name: "towerd" }' \
  'path: /api' 'path: /tower' 'secretName: "tower-cert"' 'path: /readyz' 'checksum/tower-config'; do
  grep -Fq -- "$expected" <<<"$rendered" || { echo "missing $expected" >&2; exit 1; }
done
if grep -Eq '^[[:space:]]*- path: /($|metrics|healthz|readyz)' <<<"$rendered"; then
  echo 'Tower Ingress exposes internal routes' >&2; exit 1
fi
echo 'Platform chart checks passed'
