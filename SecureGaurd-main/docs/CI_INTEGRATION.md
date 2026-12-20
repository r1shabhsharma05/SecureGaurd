# CI integration (Jenkins, CircleCI, GitHub Actions)

SecureGuard integrates with CI pipelines through an API key and two
endpoints. This is **not** a native Jenkins plugin or CircleCI orb —
it is a copy-paste pipeline step that triggers a scan, polls the
verdict, and fails the build when findings at or above your severity
threshold exist. It works the same in any CI that can run `curl`.

## Setup

1. In SecureGuard, connect the repository (GitHub/GitLab) and note its
   repository id (shown in the dashboard URL / API).
2. Create an API key with the `scan:trigger` scope
   (Settings → API Keys, OWNER/ADMIN). The key is pinned to its
   organization; store it as a CI secret, never in the repo.
3. Add the step for your CI below. Set `SECUREGAURD_URL`,
   `SECUREGAURD_API_KEY`, `SECUREGAURD_REPO_ID`, and optionally
   `FAIL_ON` (`critical` | `high` | `medium` | `low`, default `high`).

## API

```
POST /api/ci/scans            X-Api-Key: <key>
{ "repositoryId": 10, "failOn": "high" }
→ 202 { "scanId": 42, "status": "queued", "failOn": "high",
        "statusUrl": "/api/ci/scans/42?failOn=high" }

GET /api/ci/scans/42?failOn=high     X-Api-Key: <key>
→ { "scanId": 42, "status": "completed", "verdict": "fail",
    "failOn": "high",
    "counts": { "critical": 1, "high": 0, "medium": 2, "low": 5 } }
```

`verdict` is `pending` while the scan runs, then `pass`, `fail`
(any finding at or above `failOn`), or `error` (scan failed).
Triggering is rate-limited to 10 scans per 10 minutes per IP, and
monthly plan scan limits apply.

## Shared shell step

Save as `secureguard-scan.sh` in your repo (or inline it):

```bash
#!/usr/bin/env bash
set -euo pipefail
FAIL_ON="${FAIL_ON:-high}"
RESP=$(curl -sf -X POST "$SECUREGAURD_URL/api/ci/scans" \
  -H "X-Api-Key: $SECUREGAURD_API_KEY" -H 'Content-Type: application/json' \
  -d "{\"repositoryId\": $SECUREGAURD_REPO_ID, \"failOn\": \"$FAIL_ON\"}")
STATUS_URL=$(echo "$RESP" | jq -r .statusUrl)
for i in $(seq 1 60); do
  OUT=$(curl -sf "$SECUREGAURD_URL$STATUS_URL" -H "X-Api-Key: $SECUREGAURD_API_KEY")
  VERDICT=$(echo "$OUT" | jq -r .verdict)
  echo "SecureGuard: $OUT"
  case "$VERDICT" in
    pass) exit 0 ;;
    fail|error) exit 1 ;;
  esac
  sleep 10
done
echo "SecureGuard scan did not finish in time" >&2
exit 1
```

## Jenkins (declarative pipeline)

```groovy
stage('SecureGuard scan') {
  environment {
    SECUREGAURD_URL = 'https://securegaurd.onrender.com'
    SECUREGAURD_API_KEY = credentials('secureguard-api-key')
    SECUREGAURD_REPO_ID = '10'
    FAIL_ON = 'high'
  }
  steps { sh 'bash secureguard-scan.sh' }
}
```

## CircleCI

```yaml
jobs:
  secureguard:
    docker: [{ image: cimg/base:stable }]
    steps:
      - checkout
      - run:
          name: SecureGuard scan
          command: bash secureguard-scan.sh
          environment:
            SECUREGAURD_URL: https://securegaurd.onrender.com
            SECUREGAURD_REPO_ID: "10"
            FAIL_ON: high
          # SECUREGAURD_API_KEY comes from project env vars / a context
```

## GitHub Actions

```yaml
- name: SecureGuard scan
  env:
    SECUREGAURD_URL: https://securegaurd.onrender.com
    SECUREGAURD_API_KEY: ${{ secrets.SECUREGAURD_API_KEY }}
    SECUREGAURD_REPO_ID: "10"
    FAIL_ON: high
  run: bash secureguard-scan.sh
```

## Notes

- The scan runs against the connected repository's current state on
  the configured branch, not the CI checkout.
- A `read`-only key can poll verdicts but cannot trigger scans.
- Free-tier hosting can cold-start; the poll loop tolerates slow
  first responses. Increase the loop count for large repositories.
