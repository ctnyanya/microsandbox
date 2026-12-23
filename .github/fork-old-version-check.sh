#!/usr/bin/env bash
# Fork-only: what the released v0.8.7 does when it meets the new setting.
set -uo pipefail

export DUMMY_TOKEN=not-a-real-token
OLD=$(mktemp -d)
curl -fsSL https://github.com/superradcompany/microsandbox/releases/download/v0.8.7/microsandbox-linux-x86_64.tar.gz | tar -xz -C "$OLD"
OLD_MSB=$(find "$OLD" -name msb -type f | head -1); chmod +x "$OLD_MSB"
"$OLD_MSB" --version
FAILED=0
IMAGE=ghcr.io/superradcompany/ci/curl
SECRET=(--secret 'DUMMY_TOKEN@httpbin.org')

expect() { # DESCRIPTION EXPECTED_EXIT REGEX COMMAND...
  local description=$1 exit=$2 regex=$3 out code; shift 3
  out=$("$@" </dev/null 2>&1); code=$?
  if { [[ $exit == 0 && $code == 0 ]] || [[ $exit == nonzero && $code != 0 ]]; } && [[ $out =~ $regex ]]; then
    echo "PASS  $description"
  else
    echo "FAIL  $description"; FAILED=1
  fi
  echo "$out" | grep -v INFO | tail -8 | sed "s/^/        /"; echo "        exit=$code"
}

printf 'image: %s\nnetwork:\n  tls:\n    enabled: true\n    intercept_scope: secret-hosts\n' "$IMAGE" > "$OLD/new.yaml"
expect "new CLI refuses the scope with an old runtime" nonzero 'TLS interception scope.*upgrade msb' \
  env MSB_PATH="$OLD_MSB" msb run --name old-runtime --replace "${SECRET[@]}" --tls-intercept-scope secret-hosts "$IMAGE" -- true
expect "new CLI without the scope still works with an old runtime" 0 'started' \
  env MSB_PATH="$OLD_MSB" msb run --name old-runtime-default --replace "${SECRET[@]}" "$IMAGE" -- echo started
expect "old CLI refuses the flag" nonzero 'tls-intercept-scope' \
  env MSB_PATH="$OLD_MSB" "$OLD_MSB" run --name old-flag --replace "${SECRET[@]}" --tls-intercept-scope secret-hosts "$IMAGE" -- true
expect "old CLI refuses the configuration file" nonzero 'invalid sandbox configuration' \
  env MSB_HOME="$OLD/home" MSB_PATH="$OLD_MSB" "$OLD_MSB" run --name old-yaml --replace --conf "$OLD/new.yaml" -- true
expect "new CLI accepts the configuration file" 0 'started' \
  msb run --name new-yaml --replace --conf "$OLD/new.yaml" -- echo started
expect "new CLI saves a sandbox with the scope" 0 'started' \
  msb run --name saved-scope --replace "${SECRET[@]}" --tls-intercept-scope secret-hosts "$IMAGE" -- echo started
msb inspect saved-scope --format json 2>/dev/null | grep -m1 -A0 intercept_scope
expect "old CLI refuses to open the saved sandbox" nonzero 'Update your SDK and msb.*unrecognized migration history' \
  env MSB_PATH="$OLD_MSB" "$OLD_MSB" start saved-scope
expect "new CLI still opens it" 0 '' msb start saved-scope
msb rm -f saved-scope old-runtime old-runtime-default old-flag old-yaml new-yaml >/dev/null 2>&1
exit "$FAILED"
