#!/usr/bin/env bash
# E11 + E12: start a disposable BOMHort with its documented Docker Compose
# configuration, ingest only the SBOMs this experiment generated, probe the
# read API (E12) and run an OWASP ZAP baseline scan against it (E11).
# Run only on a throwaway host (the CI runner): it uses the default compose
# project and ports 8080/8090/8123/9000.
# Needs: docker compose, python3, curl. Inputs: $OUT/runtime/sbom, $OUT/frontend/sbom.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
OUT="${OUT:?set OUT}"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
d="$OUT/stack"; mkdir -p "$d/sboms" "$d/zap"
: > "$d/steps.txt"
step() { echo "$1=$2" | tee -a "$d/steps.txt"; }

# Only generated SBOMs, nothing from the repository's demo set.
cp "$OUT"/frontend/sbom/*.json "$d/sboms/" 2>/dev/null
cp "$OUT"/runtime/sbom/*.cdx.json "$d/sboms/" 2>/dev/null
cp "$OUT"/runtime/sbom/*.spdx.json "$d/sboms/" 2>/dev/null
ls "$d/sboms" > "$d/ingested-files.txt"
# What each ingested document contains, before BOMHort sees it (normalisation baseline for E12).
python3 -I "$here/sbom_inventory.py" "$d/sbom_inventory.csv" "$d"/sboms/*.json > /dev/null 2>&1 || true
step started_at "$(date -u +%FT%TZ)"

cd "$repo"
sed -e 's/^SKIP_OSV=true/SKIP_OSV=false/' -e "s#^SBOM_SOURCE_DIR=.*#SBOM_SOURCE_DIR=$d/sboms#" -e 's/^SBOM_LIMIT=.*/SBOM_LIMIT=0/' .env.example > .env
echo "RATE_LIMIT_MAX=0" >> .env
start=$(date +%s)
if docker compose up --build -d > "$d/compose-up.log" 2>&1; then step compose_up ok; else step compose_up failed; fi
for i in $(seq 1 60); do curl -sf http://localhost:8080/readyz >/dev/null && break; sleep 5; done
curl -sf http://localhost:8080/readyz >/dev/null && step api_ready "$(( $(date +%s) - start ))s" || step api_ready no
curl -sf -o /dev/null http://localhost:8090/ && step ui_ready yes || step ui_ready no

# Wait for the ingestion queue to drain (same query as `make ui-e2e-wait`, longer budget).
q="SELECT countIf(s IN ('pending','processing')) FROM (SELECT argMax(status, created_at) AS s FROM ingestion_queue GROUP BY job_id)"
for i in $(seq 1 240); do
  n=$(docker compose exec -T clickhouse clickhouse-client --database=bomhort --query "$q" 2>/dev/null || echo err)
  [ "$n" = "0" ] && break; sleep 5
done
step queue_pending_at_end "$n"
step ingest_seconds "$(( $(date +%s) - start ))"
docker compose exec -T clickhouse clickhouse-client --database=bomhort --query \
  "SELECT s, count() FROM (SELECT argMax(status, created_at) AS s FROM ingestion_queue GROUP BY job_id) GROUP BY s FORMAT JSONEachRow" > "$d/queue.jsonl" 2>/dev/null
docker compose images --format json > "$d/compose-images.json" 2>/dev/null || true

python3 -I "$here/probe_bomhort.py" "$d" http://localhost:8080 > "$d/probe.log" 2>&1 && step probe ok || step probe failed

# ZAP baseline: passive scan + spider, authorised local targets only.
chmod 777 "$d/zap"
for t in "ui http://localhost:8090" "api http://localhost:8080/api/v1/sboms"; do
  set -- $t
  docker run --rm --network host -v "$d/zap:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t "$2" -J "zap-$1.json" -r "zap-$1.html" -I -m 2 > "$d/zap/zap-$1.log" 2>&1
  step "zap_$1" "exit_$?"
done
docker image inspect -f '{{.Id}}' "$ZAP_IMAGE" > "$d/zap/zap-image-id.txt" 2>/dev/null

step finished_at "$(date -u +%FT%TZ)"
docker compose logs --no-color --tail=300 > "$d/compose-logs.txt" 2>&1
docker compose down -v > /dev/null 2>&1
rm -f .env
