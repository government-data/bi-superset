#!/bin/bash
# The sign-in under the application root (/bi): every URL Superset hands
# the browser on the way to the core's provider carries /bi.
#
# Found on a pilot (2026-12-01, bi-superset 0.2.0): Superset 6.1.0's own
# login page (a React page) builds its provider button as
# `/login/<provider>`, without SUPERSET_APP_ROOT, so under /bi it lands
# outside the module. The module's configuration replaces /login/ with
# QdAuthOAuthView: it goes straight to the only provider, and with a
# sign-in error to show renders Flask-AppBuilder's page, whose button keeps
# the root.
#
# Runs the module's image, built from this checkout, with its real
# configuration behind a Traefik v3.6 stand-in of the core's route
# (`PathPrefix(/bi/)`, TLS), with PostgreSQL 16 and Valkey, and a stand-in
# provider that serves only its discovery document. Checks the redirects,
# the authorize request's redirect_uri and the error page's link. Prints
# paths and statuses, never a secret (throwaway ones, in a temporary
# folder). Containers, volumes and the network qs-verify-bi-approot-…,
# removed on exit, also on failure. Run alone (AGENTS.md), from the
# repository's root:
#
#   bash tools/verify/app-root-login.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
P=qs-verify-bi-approot
APP=qd.verify.example
IMAGE=$P:image
POSTGRES=postgres:16-alpine
VALKEY=valkey/valkey:9.0.8-alpine
TRAEFIK=traefik:v3.6
D=$(mktemp -d)
PASSED=0
FAILED=0

cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  docker image rm "$IMAGE" >/dev/null 2>&1
  rm -rf "$D"
}
trap cleanup EXIT

expect() { # WHAT WANT GOT
  if [ "$2" = "$3" ]; then printf '[OK  ] %s\n' "$1"; PASSED=$((PASSED + 1))
  else printf '[FAIL] %s\n       want: %s\n       got:  %s\n' "$1" "$2" "$3"; FAILED=$((FAILED + 1)); fi
}

for c in rustc cc1plus; do
  pgrep -x "$c" >/dev/null && { echo "a compiler ($c) is running: run this alone"; exit 1; }
done

# --- The image, the secrets, the stand-ins ------------------------------------
docker build -q -f image/Dockerfile -t "$IMAGE" . >/dev/null || exit 1
mkdir -p "$D/s" "$D/issuer/.well-known" "$D/dyn"
for s in secret-key database-password oidc-people-secret oidc-machine-secret valkey-password; do
  openssl rand -hex 24 >"$D/s/$s"
done
cat >"$D/issuer/.well-known/openid-configuration" <<JSON
{"issuer": "http://issuer:8000", "authorization_endpoint": "https://$APP/api/oauth/authorize",
 "token_endpoint": "http://issuer:8000/token", "jwks_uri": "http://issuer:8000/jwks"}
JSON
cat >"$D/dyn/routes.yml" <<YML
http:
  routers:
    bi: { rule: "Host(\`$APP\`) && PathPrefix(\`/bi/\`)", entryPoints: [websecure], tls: {}, service: superset }
  services:
    superset: { loadBalancer: { servers: [{ url: "http://superset:8088" }] } }
YML
chmod -R a+rX "$D"

docker network create "$P" >/dev/null || exit 1
docker run -d --name "$P-postgres" --network "$P" --network-alias postgres -e POSTGRES_USER=bi_superset \
  -e POSTGRES_PASSWORD="$(cat "$D/s/database-password")" -e POSTGRES_DB=bi_superset "$POSTGRES" >/dev/null
docker run -d --name "$P-valkey" --network "$P" --network-alias valkey -v "$D/s:/s:ro" --user 1000:1000 \
  --entrypoint sh "$VALKEY" -c 'exec valkey-server --requirepass "$(cat /s/valkey-password)" --save ""' >/dev/null
docker run -d --name "$P-issuer" --network "$P" --network-alias issuer -v "$D/issuer:/srv:ro" \
  --entrypoint /app/.venv/bin/python "$IMAGE" -I -m http.server -d /srv 8000 >/dev/null
docker run -d --name "$P-traefik" --network "$P" --network-alias "$APP" -v "$D/dyn:/dyn:ro" "$TRAEFIK" \
  --entryPoints.websecure.address=:443 --providers.file.directory=/dyn --log.level=ERROR >/dev/null

# superset RUN-ARGS -- COMMAND: the module's image as compose.yml runs it.
superset() {
  local args=()
  while [ "$1" != -- ]; do args+=("$1"); shift; done
  shift
  docker run "${args[@]}" --network "$P" --user 1000:1000 --read-only --tmpfs /tmp --tmpfs /app/superset_home \
    -v "$D/s:/run/secrets:ro" -e SUPERSET_APP_ROOT=/bi -e QD_OIDC_ISSUER=http://issuer:8000 \
    -e QD_OIDC_PEOPLE_CLIENT_ID=bi-superset -e QD_OIDC_MACHINE_CLIENT_ID=bi-superset-machine \
    -e QD_DB_HOST=postgres -e QD_DB_USER=bi_superset -e QD_DB_NAME=bi_superset -e QD_DB_SSLMODE=disable \
    -e QD_TRINO_URL=https://trino.invalid:8443 "$IMAGE" "$@"
}
for _ in $(seq 30); do docker exec "$P-postgres" pg_isready -q -U bi_superset && break; sleep 2; done
superset --rm --entrypoint /app/.venv/bin/superset -- db upgrade >"$D/upgrade.log" 2>&1 ||
  { echo "superset db upgrade failed"; tail -20 "$D/upgrade.log"; exit 1; }
superset -d --name "$P-superset" --network-alias superset --entrypoint /app/.venv/bin/gunicorn -- \
  --workers 1 --threads 4 --worker-class gthread --bind 0.0.0.0:8088 "superset.app:create_app()" >/dev/null
for _ in $(seq 60); do
  docker exec "$P-superset" curl -fsS -o /dev/null http://127.0.0.1:8088/bi/health 2>/dev/null && break
  sleep 3
done

# get PATH [CURL-ARGS]: a GET through Traefik with a cookie jar, as a browser.
get() {
  local path=$1; shift
  docker run --rm --network "$P" -v "$D:/d" --user "$(id -u)" --entrypoint curl "$IMAGE" -ksS \
    -b /d/jar -c /d/jar "https://$APP$path" "$@"
}
loc() { get "$1" -o /dev/null -w '%{http_code} %{redirect_url}'; }
query() { # URL NAME: one query parameter, decoded
  python3 -I -c 'import sys, urllib.parse as u; print(u.parse_qs(u.urlsplit(sys.argv[1]).query)[sys.argv[2]][0])' "$1" "$2"
}

echo "== Superset's redirects stay under /bi"
expect "/bi/ to the welcome page" "302 https://$APP/bi/superset/welcome/" "$(loc /bi/)"
R=$(loc /bi/superset/welcome/)
expect "the welcome page, signed out, to /bi/login/" "302 https://$APP/bi/login/" "${R%%\?*}"

echo "== /bi/login/ goes straight to the provider, under /bi"
NEXT=%2Fbi%2Fsuperset%2Fwelcome%2F
expect "/bi/login/?next=… to /bi/login/qd with the same next" "302 https://$APP/bi/login/qd?next=/bi/superset/welcome/" \
  "$(loc "/bi/login/?next=$NEXT")"
R=$(loc "/bi/login/qd?next=$NEXT")
expect "/bi/login/qd to the provider's authorize endpoint" "302 https://$APP/api/oauth/authorize" "${R%%\?*}"
expect "  its redirect_uri (module.yaml's redirect_paths)" "https://$APP/bi/oauth-authorized/qd" \
  "$(query "${R#* }" redirect_uri)"
expect "  its state carries next" "/bi/superset/welcome/" \
  "$(python3 -I -c 'import base64, json, sys
p = sys.argv[1].split(".")[1]
print(json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))["next"][0])' "$(query "${R#* }" state)")"

echo "== A sign-in error is shown, not looped, and its button keeps /bi"
R=$(loc "/bi/oauth-authorized/qd?code=x&state=x")
expect "a refused callback back to /bi/login/" "302 https://$APP/bi/login/" "$R"
get /bi/login/ -o /d/error.html -w '%{http_code}' >"$D/code"
expect "/bi/login/ with the error: a page (200), not a redirect" 200 "$(cat "$D/code")"
expect "  the page's sign-in base URL" '/bi/login/' \
  "$(sed -n 's/.*var baseLoginUrl = "\([^"]*\)".*/\1/p' "$D/error.html")"
expect "  the next visit goes straight to the provider again" "302 https://$APP/bi/login/qd" "$(loc /bi/login/)"

echo "== Outside /bi is not the module's"
expect "/login/qd without /bi (what Superset's own page linked to)" 404 \
  "$(get "/login/qd?next=$NEXT" -o /dev/null -w '%{http_code}')"

echo
echo "passed $PASSED, failed $FAILED"
[ "$FAILED" = 0 ] && echo "ALL OK" || exit 1
