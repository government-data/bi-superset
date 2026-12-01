# bi-superset

The BI module of Quality Data: Apache Superset draws the quality indicators,
read from the lake's gold layer through Trino as the person who looks at
them. Installed and updated by `quality-sdk` (`qd module add bi-superset`).

Work in progress: the image, its configuration, the services and the
manifest come in the next changes.

## Verification

Scripts in `tools/verify/` check external behaviour against the pinned
images; each runs alone and removes its `qs-verify-…` containers on exit.

- `app-root-login.sh` (2026-11-30, Superset 6.1.0, Flask-AppBuilder 5.0.2,
  Traefik v3.6): the sign-in under `/bi`. Superset's own login page links
  its provider button to `/login/<provider>` without `SUPERSET_APP_ROOT`
  (its React page builds the path; the server's redirects and the OAuth
  `redirect_uri` already carry `/bi`). The module replaces `/login/` with a
  view that goes straight to the only provider (`/bi/login/qd`), and shows
  Flask-AppBuilder's page, whose link keeps `/bi`, when a sign-in error is
  to be shown. Found: 11 checks pass; `redirect_uri` is
  `https://<host>/bi/oauth-authorized/qd`, as `module.yaml` registers.
