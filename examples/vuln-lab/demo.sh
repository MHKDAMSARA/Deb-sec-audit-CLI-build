#!/usr/bin/env bash
# deb-sec-audit vulnerable lab demo. Runs INSIDE the lab container (examples/Dockerfile.vuln-lab).
# The container is intentionally insecure: never publish its ports to a real network.
set -uo pipefail

LAB=/opt/vuln-lab
OUT=${OUT:-/out}
PYTHON=/opt/venv/bin/python
mkdir -p "$OUT" /run/sshd

echo "==> Starting the weakly configured sshd (sshd now listens on 0.0.0.0:22)"
ssh-keygen -A >/dev/null
/usr/sbin/sshd -t && /usr/sbin/sshd

echo "==> Scanning: mock /proc + /sys fixtures, live sshd -T / apt-config / ss"
deb-sec-audit scan --skip-cve \
    --proc-root "$LAB/proc" --sys-root "$LAB/sys" \
    --save-baseline "$OUT/current.json" \
    --sarif-out "$OUT/report.sarif" \
    --remediate-out "$OUT/remediate.sh"

echo "==> Drift against the hardened baseline (exit code 1 = drift detected)"
deb-sec-audit diff "$LAB/baseline.json" "$OUT/current.json"
echo "diff exit code: $?"
deb-sec-audit diff --json "$LAB/baseline.json" "$OUT/current.json" >"$OUT/drift.json"

echo "==> Remediation script preview (dry-run, changes nothing)"
"$OUT/remediate.sh" | tail -n 20

echo "==> Verifying the expected lab findings"
"$PYTHON" "$LAB/verify.py" "$OUT"
status=$?

if [[ -n "${HOST_UID:-}" ]]; then
    chown -R "${HOST_UID}:${HOST_GID:-$HOST_UID}" "$OUT"
fi
echo "Artefacts: current.json drift.json report.sarif remediate.sh (in the mounted /out directory)"
exit "$status"
