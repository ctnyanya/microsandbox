#!/usr/bin/env bash
# Fork-only: reproduces superradcompany/microsandbox issue 2349 in a real VM.
# The same nested container request runs with and without an unrelated secret.
set -uo pipefail

export DUMMY_TOKEN=not-a-real-token
start='dockerd >/tmp/dockerd.log 2>&1 &
timeout 90 sh -c "until docker info >/dev/null 2>&1; do sleep 1; done" || { tail -40 /tmp/dockerd.log; exit 1; }
docker run --rm curlimages/curl -sS -o /dev/null -w "nested container: http=%{http_code}\n" https://www.wikipedia.org/
echo "nested exit=$?"
curl -sS -o /dev/null -w "guest itself: http=%{http_code}\n" https://www.wikipedia.org/ 2>&1 || wget -q -O /dev/null https://www.wikipedia.org/
echo "guest exit=$?"'

run() {
  local name=$1; shift
  echo "::group::$name"
  timeout 400 msb run --name "$name" --replace --memory 2G --root-disk flat:10G "$@" \
    --script start="$start" --entrypoint start docker:dind </dev/null 2>&1 | tee "/tmp/$name.log"
  echo "::endgroup::"
  msb rm -f "$name" >/dev/null 2>&1
}

run repro-no-secret
run repro-with-secret --secret 'DUMMY_TOKEN@httpbin.org'

echo "=== summary"
grep -H -E 'http=|exit=|curl: ' /tmp/repro-*.log
