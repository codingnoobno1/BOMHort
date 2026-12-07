#!/usr/bin/env bash
# E8 runtime lifecycle matrix: build the same fixture on four digest-pinned
# Node.js images, record what each image is, and generate CycloneDX and SPDX
# SBOMs with Trivy and Syft. A failed build is recorded, not fatal.
# Needs: docker, trivy, syft, python3. Output: $OUT/runtime/.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:?set OUT}"
d="$OUT/runtime"; mkdir -p "$d/sbom" "$d/sbom-variants"
: > "$d/meta.jsonl"
echo "started_at=$(date -u +%FT%TZ)" > "$d/timestamps.txt"

python3 -I -c 'import json,sys
for r in json.load(open(sys.argv[1]))["runtimes"]: print(r["major"], r["version"], r["image"])' \
  "$here/runtime/runtimes.json" |
while read -r major version image; do
  case "$image" in *@sha256:*) ;; *) echo "refusing unpinned image $image" >&2; exit 1;; esac
  tag="bomhort-exp-node:$major"
  start=$(date +%s)
  if docker build -q --pull --build-arg "NODE_IMAGE=$image" -t "$tag" "$here/runtime" > "$d/build-$major.log" 2>&1; then
    build=ok
  else
    build=failed
  fi
  secs=$(( $(date +%s) - start ))
  id=""; size=""; node=""; os=""
  if [ "$build" = ok ]; then
    id=$(docker image inspect -f '{{.Id}}' "$tag")
    size=$(docker image inspect -f '{{.Size}}' "$tag")
    # Reads version strings only; the fixture app itself is not started here.
    node=$(docker run --rm --network none "$tag" node --version 2>/dev/null || true)
    os=$(docker run --rm --network none "$tag" sh -c '. /etc/os-release; echo "$PRETTY_NAME"; cat /etc/debian_version' 2>/dev/null | paste -sd' ' || true)
    for fmt in cyclonedx spdx-json; do
      ext=$([ "$fmt" = cyclonedx ] && echo cdx || echo spdx)
      trivy image --quiet --format "$fmt" --output "$d/sbom/trivy-node$major.$ext.json" "$tag" 2>>"$d/build-$major.log" || echo "trivy $fmt failed" >>"$d/build-$major.log"
      syft scan -q "docker:$tag" -o "$([ "$fmt" = cyclonedx ] && echo cyclonedx-json || echo spdx-json)=$d/sbom/syft-node$major.$ext.json" 2>>"$d/build-$major.log" || echo "syft $fmt failed" >>"$d/build-$major.log"
    done
    trivy image --quiet --format json --scanners vuln --output "$d/trivy-vuln-node$major.json" "$tag" 2>>"$d/build-$major.log" || true
    # Runtime identity investigation (#510): image metadata and alternative
    # generator settings. Variants are analysed only, never ingested into BOMHort.
    docker image inspect "$tag" > "$d/image-$major.json" 2>/dev/null || true
    trivy image --quiet --format json --list-all-pkgs --output "$d/sbom-variants/trivy-allpkgs-node$major.trivy.json" "$tag" 2>>"$d/build-$major.log" \
      && echo "trivy_list_all_pkgs=ok" >> "$d/variants-$major.txt" || echo "trivy_list_all_pkgs=failed" >> "$d/variants-$major.txt"
    trivy image --quiet --format cyclonedx --detection-priority comprehensive --output "$d/sbom-variants/trivy-comprehensive-node$major.cdx.json" "$tag" 2>>"$d/build-$major.log" \
      && echo "trivy_comprehensive=ok" >> "$d/variants-$major.txt" || echo "trivy_comprehensive=failed" >> "$d/variants-$major.txt"
    # Syft file cataloguing switched off: tests whether the ~3,500 CycloneDX records are file entries.
    SYFT_FILE_METADATA_SELECTION=none \
      syft scan -q "docker:$tag" -o "cyclonedx-json=$d/sbom-variants/syft-nofiles-node$major.cdx.json" 2>>"$d/build-$major.log" \
      && echo "syft_no_file_metadata=ok" >> "$d/variants-$major.txt" || echo "syft_no_file_metadata=failed" >> "$d/variants-$major.txt"
  fi
  python3 -I -c 'import json,sys; print(json.dumps(dict(zip(["major","expected_version","base_image","build","build_seconds","image_id","size_bytes","node_reported","os"], sys.argv[1:]))))' \
    "$major" "$version" "$image" "$build" "$secs" "$id" "$size" "$node" "$os" >> "$d/meta.jsonl"
  echo "node $major: build=$build node=$node os=$os"
done

python3 -I "$here/analyze_runtime.py" "$d"
python3 -I "$here/sbom_inventory.py" "$d/sbom_inventory.csv" "$d"/sbom/*.json "$d"/sbom-variants/*.json
python3 -I "$here/runtime_identity.py" "$d"
# Scanner database timestamps (Trivy vulnerability DB used for the counts above).
trivy version --format json > "$d/trivy-version.json" 2>/dev/null || true
syft version -o json > "$d/syft-version.json" 2>/dev/null || true
echo "finished_at=$(date -u +%FT%TZ)" >> "$d/timestamps.txt"
