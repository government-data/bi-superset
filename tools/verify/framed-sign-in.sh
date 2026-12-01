#!/bin/bash
# Superset framed in the core's shell (the user's ruling of 2026-12-01: every
# module's page opens inside the core's frame, /apps/<id>): its pages may be
# framed by the same origin and no other, and its sign-in with the core
# completes inside the frame.
#
# Runs the module's image, built from this checkout, with its real
# configuration (`superset db upgrade` and `superset init`, no Trino) behind
# a Traefik v3.6 stand-in of the core's route (`PathPrefix(/bi/)`, TLS, the
# core's `module-headers` middleware: X-Frame-Options SAMEORIGIN), with
# PostgreSQL 16 and Valkey. A Node stand-in of the core (framed-standin.mjs)
# is its OIDC provider (RS256 id tokens; a session cookie SameSite=Strict,
# as the core's) and its shell page, and drives a headless Chromium: signed
# in to the core at the top level, the shell frames /bi/, and the frame must
# end on Superset's welcome page, signed in. It also prints Superset's
# framing headers. Needs Node 22 or later and Chromium (CHROMIUM). Prints
# paths and statuses, never a secret (throwaway ones, in a temporary
# folder). Containers, the image and the network qs-verify-bi-framed-…,
# removed on exit, also on failure. Run alone (AGENTS.md), from the
# repository's root:
#
#   bash tools/verify/framed-sign-in.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
P=qs-verify-bi-framed
APP=qd.verify.example
HTTPS_PORT=${HTTPS_PORT:-18443}
ISSUER_PORT=${ISSUER_PORT:-18480}
ORIGIN=https://$APP:$HTTPS_PORT
IMAGE=$P:image
POSTGRES=postgres:16-alpine
VALKEY=valkey/valkey:9.0.8-alpine
TRAEFIK=traefik:v3.6
D=$(mktemp -d)
FAILED=0

cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  docker image rm "$IMAGE" >/dev/null 2>&1
  rm -rf "$D"
}
trap cleanup EXIT

for c in rustc cc1plus; do
  pgrep -x "$c" >/dev/null && { echo "a compiler ($c) is running: run this alone"; exit 1; }
done

docker build -q -f image/Dockerfile -t "$IMAGE" . >/dev/null || exit 1
mkdir -p "$D/s" "$D/dyn"
for s in secret-key database-password oidc-people-secret oidc-machine-secret valkey-password; do
  openssl rand -hex 24 >"$D/s/$s"
done
cat >"$D/dyn/routes.yml" <<YML
http:
  middlewares:
    module-headers:
      headers:
        customFrameOptionsValue: "SAMEORIGIN"
        contentTypeNosniff: true
  routers:
    bi: { rule: "Host(\`$APP\`) && PathPrefix(\`/bi/\`)", entryPoints: [websecure], tls: {}, service: superset, middlewares: [module-headers] }
    core: { rule: "Host(\`$APP\`)", entryPoints: [websecure], tls: {}, service: core, priority: 1 }
  services:
    superset: { loadBalancer: { servers: [{ url: "http://superset:8088" }] } }
    core: { loadBalancer: { servers: [{ url: "http://issuer:$ISSUER_PORT" }] } }
YML
chmod -R a+rX "$D"

docker network create "$P" >/dev/null || exit 1
docker run -d --name "$P-postgres" --network "$P" --network-alias postgres -e POSTGRES_USER=bi_superset \
  -e POSTGRES_PASSWORD="$(cat "$D/s/database-password")" -e POSTGRES_DB=bi_superset "$POSTGRES" >/dev/null
docker run -d --name "$P-valkey" --network "$P" --network-alias valkey -v "$D/s:/s:ro" --user 1000:1000 \
  --entrypoint sh "$VALKEY" -c 'exec valkey-server --requirepass "$(cat /s/valkey-password)" --save ""' >/dev/null
docker run -d --name "$P-traefik" --network "$P" --add-host issuer:host-gateway \
  -p "127.0.0.1:$HTTPS_PORT:443" -v "$D/dyn:/dyn:ro" "$TRAEFIK" \
  --entryPoints.websecure.address=:443 --providers.file.directory=/dyn --log.level=ERROR >/dev/null

# superset RUN-ARGS -- COMMAND: the module's image as compose.yml runs it.
superset() {
  local args=()
  while [ "$1" != -- ]; do args+=("$1"); shift; done
  shift
  docker run "${args[@]}" --network "$P" --add-host issuer:host-gateway --user 1000:1000 --read-only \
    --tmpfs /tmp --tmpfs /app/superset_home -v "$D/s:/run/secrets:ro" -e SUPERSET_APP_ROOT=/bi \
    -e QD_OIDC_ISSUER="http://issuer:$ISSUER_PORT/api" \
    -e QD_OIDC_PEOPLE_CLIENT_ID=bi-superset -e QD_OIDC_MACHINE_CLIENT_ID=bi-superset-machine \
    -e QD_DB_HOST=postgres -e QD_DB_USER=bi_superset -e QD_DB_NAME=bi_superset -e QD_DB_SSLMODE=disable \
    -e QD_TRINO_URL=https://trino.invalid:8443 "$IMAGE" "$@"
}
for _ in $(seq 30); do docker exec "$P-postgres" pg_isready -q -U bi_superset && break; sleep 2; done
for step in "db upgrade" init; do
  # shellcheck disable=SC2086
  superset --rm --entrypoint /app/.venv/bin/superset -- $step >"$D/init.log" 2>&1 ||
    { echo "superset $step failed"; tail -20 "$D/init.log"; exit 1; }
done
superset -d --name "$P-superset" --network-alias superset --entrypoint /app/.venv/bin/gunicorn -- \
  --workers 1 --threads 4 --worker-class gthread --bind 0.0.0.0:8088 "superset.app:create_app()" >/dev/null
for _ in $(seq 60); do
  docker exec "$P-superset" curl -fsS -o /dev/null http://127.0.0.1:8088/bi/health 2>/dev/null && break
  sleep 3
done

echo "== Superset's framing headers, through the route"
for path in /bi/login/ /bi/superset/welcome/; do
  H=$(curl -ksS -o /dev/null -D - --resolve "$APP:$HTTPS_PORT:127.0.0.1" "$ORIGIN$path" | tr -d '\r')
  XFO=$(echo "$H" | grep -i '^x-frame-options:' | sed 's/^[^:]*: //' | sort -u | tr '\n' ' ')
  FA=$(echo "$H" | grep -i '^content-security-policy:' | grep -o "frame-ancestors [^;]*")
  echo "$path: X-Frame-Options: $XFO| $FA"
  if [ "$(echo "$XFO" | tr '[:lower:]' '[:upper:]')" = "SAMEORIGIN " ] && [ "$FA" = "frame-ancestors 'self'" ]; then
    echo "[OK  ] $path may be framed by the same origin only"
  else
    echo "[FAIL] $path's framing headers"; FAILED=1
  fi
done

echo "== Signed in inside the shell's frame"
CHECK="w.location.pathname === '/bi/superset/welcome/'"
if STANDIN_CLAIMS='{"bi_roles":["admin"]}' \
  node tools/verify/framed-standin.mjs "$ISSUER_PORT" "$ORIGIN" /bi/ "$CHECK"; then
  echo "[OK  ] the frame ends on Superset's welcome page, signed in"
else
  echo "[FAIL] the frame did not end on Superset signed in"; FAILED=1
  docker logs "$P-superset" 2>&1 | grep -i -E 'oauth|error' | tail -5
fi

[ "$FAILED" = 0 ] && echo "ALL OK" || exit 1
