# Tool versions and pinned inputs

Values marked "reported" were printed by the CI run; "pinned" values are set
in the scripts at the given commit.

## GitHub Actions (pinned by commit SHA, both workflows)

| Action | SHA | Tag |
|---|---|---|
| actions/checkout | `3d3c42e5aac5ba805825da76410c181273ba90b1` | v7.0.1 |
| actions/setup-node | `949feb2413d6458794dcd2491c4babbbce0c15c1` | v7.1.0 |
| actions/setup-go | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` | v7.1.0 |
| actions/upload-artifact | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | v7.0.2 |
| actions/download-artifact | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | v8.0.2 |

Pinning is checked by `deploy/helm/tests/test_workflow_security.py` (4 tests
pass for `exp-security-intel.yml`).

## Scanners and generators (phase 2, [`install_tools.sh`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/install_tools.sh))

| Tool | Version | Integrity | Reported in CI |
|---|---|---|---|
| Trivy | 0.77.0 | SHA-256 `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` | `Version: 0.77.0` |
| Syft | 1.57.2 | SHA-256 `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b` | `Version: 1.57.2` |
| Semgrep | 1.188.0 | pip version pin, no hash | `semgrep=1.188.0` |
| Bandit | 1.9.4 | pip version pin, no hash | `bandit 1.9.4` |
| gosec | v2.30.0 | `go install …@v2.30.0` (Go module checksum database) | `Version: dev` at `f0f390d`; `gosec=v2.30.0` from `a24a430` |
| OWASP ZAP | 2.17.1 | image digest `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` | — |

## Runtimes and platform (reported, run 47882296855)

| Item | Value |
|---|---|
| Runner OS | Ubuntu 26.04.1 LTS |
| Docker | 29.4.2 |
| Docker Compose | v5.1.3 |
| Python | 3.14.4 |
| Node / npm (E9) | v22.23.5 / 10.9.9 |
| Go (E10) | go1.26.9 linux/amd64 (from `backend/go.mod`) |
| Trivy vulnerability DB (run 47922156059) | updated 2026-12-07T13:03:22Z; downloaded 21:23:03Z (E8) and 21:23:15Z (E9) |
| Run metadata | from `592e52a`, every job's `versions.txt` records commit, run id, attempt and UTC time; `timestamps.txt`/`steps.txt` record start and finish |

## Base images (E8, pinned by digest)
See [E8](../experiments/E08_RUNTIME_IMAGE_MATRIX.md) and
[`runtimes.json`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/runtime/runtimes.json).

## Phase 1 (`exp01`)
Python standard library only (`pilot.py`, `report.py`); runner default
Python version not recorded in the run summary.

## Not pinned (recorded as limitation)
deps.dev, registries, endoflife.date, OSV, Trivy DB, Semgrep registry
rulesets, Debian packages inside the Node images, GitHub dependency graph.
