#!/usr/bin/env bash
# Fork-only: superradcompany/microsandbox issue 2349 in a real VM with a real
# Docker daemon, public sites and curl's own CA bundle in the nested container.
# Each check prints one line; the script fails if any result is unexpected.
set -uo pipefail

export DUMMY_TOKEN=not-a-real-token
SECRET=(--secret 'DUMMY_TOKEN@httpbin.org')
SCOPE=(--tls-intercept-scope secret-hosts)
ALLOW=(--net-default-egress deny
  --net-rule 'allow@dns,allow@*.docker.io,allow@*.docker.com,allow@*.cloudflarestorage.com'
  --net-rule 'allow@www.wikipedia.org,allow@httpbin.org')
OTHER_IP=$(getent ahostsv4 example.com | awk 'NR==1{print $1}')
WORK=$(mktemp -d)
FAILED=0

# Runs in the guest. `c LABEL [curl options]` starts a container, which has its
# own CA bundle. `ca` also hands it the sandbox CA.
cat > "$WORK/guest.sh" <<'GUEST'
dockerd >/tmp/dockerd.log 2>&1 &
timeout 90 sh -c "until docker info >/dev/null 2>&1; do sleep 1; done" || { tail -40 /tmp/dockerd.log; exit 1; }
docker pull -q curlimages/curl || { tail -20 /tmp/dockerd.log; exit 1; }
CA=
c() {
  label=$1; shift
  body=$(docker run --rm $CA curlimages/curl -sS -m 25 --retry 3 --retry-connrefused -w '\nhttp=%{http_code}' "$@" 2>/tmp/err)
  code=$?
  got=$(echo "$body" | sed -n 's/.*Bearer \([^"]*\)".*/\1/p' | head -1)
  echo "RESULT $label: exit=$code $(echo "$body" | tail -1) got=${got:--} $(grep -m1 -o 'curl: .*' /tmp/err | cut -c1-90)"
}
with_ca() { CA="-v /.msb/tls/ca.pem:/msb.pem:ro -e CURL_CA_BUNDLE=/msb.pem"; "$@"; CA=; }
AUTH="Authorization: Bearer ${DUMMY_TOKEN:-none}"
GUEST

run() { # NAME GUEST_COMMANDS [msb options]
  local name=$1 commands=$2; shift 2
  echo "::group::$name"
  timeout 400 msb run --name "$name" --replace --memory 2G --root-disk flat:10G "$@" \
    -e OTHER_IP="$OTHER_IP" --script start="$(cat "$WORK/guest.sh"; echo "$commands")" \
    --entrypoint start docker:dind </dev/null 2>&1 | tee "$WORK/$name.log"
  echo "::endgroup::"
  msb rm -f "$name" >/dev/null 2>&1
}

check() { # DESCRIPTION LOG LABEL REGEX
  local line
  line=$(grep -m1 "^RESULT $3:" "$WORK/$2.log" | tr -d '\r')
  # Name what the site received, so the log needs no token-like text.
  line=${line//got=$DUMMY_TOKEN/got=REAL-VALUE}
  line=${line//'got=$MSB_DUMMY_TOKEN'/got=PLACEHOLDER}
  if [[ $line =~ $4 ]]; then
    echo "PASS  $1"
  else
    echo "FAIL  $1"; FAILED=1
  fi
  echo "        ${line:-no result}"
}

WIKI='c wiki -o /dev/null https://www.wikipedia.org/'
OTHER='c other -H "$AUTH" https://postman-echo.com/headers'
SECRET_HOST='c secret-own-ca -o /dev/null https://httpbin.org/headers
with_ca c secret -H "$AUTH" https://httpbin.org/headers'
# 1. a name off the list  2. the same with its real address, skipping DNS
# 3. an allowed name at an address off the list  4. a name off the list at an allowed address
ESCAPES='c off-list -o /dev/null https://example.com/
c off-list-ip -k -o /dev/null --resolve example.com:443:$OTHER_IP https://example.com/
c lie-about-name -k -o /dev/null --resolve www.wikipedia.org:443:$OTHER_IP https://www.wikipedia.org/
c off-list-name-allowed-ip -k -o /dev/null --connect-to example.com:443:www.wikipedia.org:443 https://example.com/'

run a-no-secret "$WIKI"
run b-secret "$WIKI" "${SECRET[@]}"
run c-scope "$WIKI
$OTHER
$SECRET_HOST
$ESCAPES" "${SECRET[@]}" "${SCOPE[@]}"
run d-strict-list "$WIKI" "${SECRET[@]}" "${ALLOW[@]}"
run e-strict-list-scope "$WIKI
$SECRET_HOST" "${SECRET[@]}" "${ALLOW[@]}" "${SCOPE[@]}"
run f-list-scope "$WIKI
$SECRET_HOST
$ESCAPES" "${SECRET[@]}" "${ALLOW[@]}" "${SCOPE[@]}" --net-strict false

echo "=== results"
OK='exit=0 http=200'; CERT='exit=60 '; BLOCKED='exit=35 http=000 .*unexpected eof'
echo "[a] no secret"
check "container reaches another site" a-no-secret wiki "$OK"
echo "[b] unrelated secret, default scope: the reported problem"
check "container gets a certificate error" b-secret wiki "$CERT"
echo "[c] unrelated secret, scope secret-hosts"
check "container reaches another site" c-scope wiki "$OK"
check "another site gets the placeholder, not the secret" c-scope other "$OK got=PLACEHOLDER"
check "the secret host is still inspected" c-scope secret-own-ca "$CERT"
check "the secret host gets the secret" c-scope secret "$OK got=REAL-VALUE"
echo "    controls: without an allow list, the requests that [f] must block reach the site"
echo "    (an alert is the site's own answer to a name it does not serve)"
check "a site off the list" c-scope off-list "$OK"
check "its address without DNS" c-scope off-list-ip "$OK"
check "a listed name at another address" c-scope lie-about-name 'exit=0 http=[1-5]|alert handshake failure'
check "another name at a listed address" c-scope off-list-name-allowed-ip 'exit=0 http=[1-5]'
echo "[d] allow list, strict, default scope"
check "container gets a certificate error" d-strict-list wiki "$CERT"
echo "[e] allow list, strict, scope secret-hosts: strict is not relaxed"
check "container still gets a certificate error" e-strict-list-scope wiki "$CERT"
check "the secret host gets the secret" e-strict-list-scope secret "$OK got=REAL-VALUE"
echo "[f] allow list, --net-strict false, scope secret-hosts"
check "container reaches a listed site" f-list-scope wiki "$OK"
check "the secret host gets the secret" f-list-scope secret "$OK got=REAL-VALUE"
check "a site off the list is blocked" f-list-scope off-list "$BLOCKED"
check "its address without DNS is blocked" f-list-scope off-list-ip "$BLOCKED"
check "a listed name at another address is blocked" f-list-scope lie-about-name "$BLOCKED"
check "another name at a listed address is blocked" f-list-scope off-list-name-allowed-ip "$BLOCKED"
exit "$FAILED"
