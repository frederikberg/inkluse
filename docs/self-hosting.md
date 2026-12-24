# Running a vault

The vault stores sealed records, sealed attachments and signed statements for many people, and
holds no key. It is a FastAPI application with a Postgres database for records and statements
and a volume for the attachments. It checks every token itself against an OpenID Connect
identity provider and keeps no passwords. What its operator can and cannot see is in
[trust-model.md](trust-model.md).

## What you need

- **Postgres.** The vault applies its migrations at start.
- **A volume** for sealed attachments, mounted at `/data/blobs`. It also holds an import archive
  while it is verified, so it needs room for the largest one besides the data
  (`limits.max_import_bytes`). Quotas are not checked against the disk: size the volume and the
  database's disk for the sum of the quotas, plus that room. A write that finds the storage full
  is answered 507 `storage_full`, and the phone reports it as a full archive.
- **An OpenID Connect identity provider** that issues signed access tokens, and one client in it
  for the phone apps and the command line (below).
- **A public HTTPS address.** The vault serves plain HTTP on port 8080 and expects TLS to end in
  front of it. Everything it serves is under `/api`. The phone apps refuse a vault address that
  is not `https://`, except one on the phone itself.

## Configuration

Every setting, with its default and an explanation, is in
[`config/vault.yaml`](../config/vault.yaml), which the image carries. The vault reads that file,
then a sparse `config-custom/vault.override.yaml`, then environment variables
`INKLUSE_VAULT_<SECTION>_<KEY>` (lists comma-separated), and refuses to start when a required
value is missing. A variable starting with `INKLUSE_VAULT_` that names no setting also stops the
start, so a typo does not leave a setting at its default. Required, with no default:

- `INKLUSE_VAULT_DATABASE_URL`: `postgresql://user:password@host:5432/db`. This is the one
  secret.
- `vault.base_url`: the vault's public address, exactly as clients reach it, without a trailing
  slash (the vault refuses to start with one). Archive creations and purges are signed for this
  address, so a statement made for one vault is refused by every other.
- `auth.issuer`, `auth.jwks_url`, `auth.audiences`: who issues tokens, where its keys are, and
  which audiences a token may name.

What the phone apps need to sign in, `/api/auth/config` serves from `auth.native_client_id` and
`auth.native_scopes`; set them, or the apps cannot sign in.

## The identity provider's client

The phone apps and `inkluse` sign in through one public client with PKCE, the one
`auth.native_client_id` names. Its redirect URIs:

- `com.frederikberg.inkluse:/signed-in` for the iPhone app,
- `com.frederikberg.inkluse:/auth/callback` for the Android app,
- `http://127.0.0.1:<port>/callback` for `inkluse login`, which listens on a free port of the
  loopback address, so the client has to accept a loopback redirect on any port.

Tokens of that client must be JWTs, carry an audience from `auth.audiences`, and live no longer
than `auth.max_token_lifetime_seconds`. Turn refresh tokens on for the client: the vault's default
`auth.native_scopes` asks for `offline_access`, without which most providers issue none, and a
phone's sign-in then ends with its first access token. Three more settings concern sign-ins on
phones:

- `auth.native_handle_claim` and `auth.native_handle_pattern` tell one sign-in of a person from
  the next, so each can be revoked on its own. `config/vault.yaml` has the values for Zitadel.
- `auth.sign_in_days`: how many days a sign-in lasts at the identity provider before its person
  has to sign in again (the refresh token's lifetime). The vault does not enforce it; it tells the
  apps, which show *Sign-in ends* and notify a week before. Leave it empty where a sign-in does
  not end or you do not know.

## Operators, invites and archives

- **Operators** (`auth.operator_subjects`) administer the vault with `inkluse operator`: invite
  codes (made, listed, cancelled), every archive's usage, quotas
  ([command-line.md](command-line.md#running-a-vault); the routes are under `/api/v1/admin` in
  [`spec/api/openapi.yaml`](../spec/api/openapi.yaml)). Being an operator grants no access to any archive's data. An operator may create an archive without
  an invite; it gets the quota `auth.operator_quota_bytes`.
- **Everyone else** creates an archive with an invite code, typed into the phone app where the
  archive is created, or with `inkluse init --invite-from …` on a computer
  ([phone-apps.md](phone-apps.md#with-an-invite-code)).
- **Reader identities.** Subjects in `auth.operator_reader_subjects` (for example the machine
  identity your own computers sign in with) read every archive an operator administers, as role
  reader, and nothing of anyone else's archives. This is decided on every request against the
  current lists and stored nowhere. Everyone else adds a reader with `inkluse members add`.

## Inviting someone

Another person needs four things from whoever runs the vault:

- **A sign-in at the vault's identity provider.** How they get one is that provider's business: an
  account you create for them, an invitation of its own, or a login it federates.
- **An invite code.** Signed in as an operator, run `inkluse operator invite --note "<whom it is
  for>"` and pipe the line it writes into the message (or `--to <sink>`; it is not printed on a
  terminal). The code creates one archive, once, before it expires; it sets that archive's quota. A code sent to the wrong
  person is cancelled with `inkluse operator invites cancel <id>`.
- **The app.** On an iPhone, a TestFlight invitation from whoever ships the build they install
  (a build of your own: [development.md](development.md#shipping-your-own-iphone-build)); on
  Android, the APK attached to each release.
- **The vault's address**: exactly what `vault.base_url` says.

They follow [phone-apps.md](phone-apps.md) and type the code where the app creates the archive. When
the archive fills up, the phone says so; `inkluse operator archives` shows how full every archive
is, and `inkluse operator quota <archive> <size>` gives one more room.

## With Helm

The chart is published with every release as an OCI artifact:

```bash
helm install inkluse-vault oci://ghcr.io/frederikberg/charts/inkluse-vault \
  --version <version> -f values.yaml
```

[`values.yaml`](../charts/inkluse-vault/values.yaml) explains every value; the chart's names are
the configuration's in camel case (`vault.baseUrl`, `auth.operatorReaderSubjects`,
`auth.signInDays`), and `config:` takes any other setting of `config/vault.yaml` as a sparse
override. The database URL comes from an existing Secret (`database.existingSecret`, key
`database.urlKey`); the chart creates no database. A minimal installation is
[`examples/values-example.yaml`](../charts/inkluse-vault/examples/values-example.yaml).

The vault keeps per-process state and its volume is ReadWriteOnce, so it runs as exactly one pod.

## With a container

The image is `ghcr.io/frederikberg/inkluse-vault:<version>`. It runs as an unprivileged user
(uid 1000), migrates the database and serves on port 8080:

```bash
docker run -d --name inkluse-vault -p 8080:8080 \
  -v inkluse-blobs:/data/blobs \
  -e INKLUSE_VAULT_DATABASE_URL='postgresql://inkluse:<password>@db.example.org:5432/inkluse' \
  -e INKLUSE_VAULT_VAULT_BASE_URL=https://vault.example.org \
  -e INKLUSE_VAULT_AUTH_ISSUER=https://id.example.org \
  -e INKLUSE_VAULT_AUTH_JWKS_URL=https://id.example.org/oauth/v2/keys \
  -e INKLUSE_VAULT_AUTH_AUDIENCES=<audience> \
  -e INKLUSE_VAULT_AUTH_OPERATOR_SUBJECTS=<your subject> \
  -e INKLUSE_VAULT_AUTH_NATIVE_CLIENT_ID=<client id> \
  ghcr.io/frederikberg/inkluse-vault:<version>
```

## Running it

- `GET /api/health` answers whether the vault and its database are up.
- Each sign-in may make `limits.requests_per_second` requests on average, with a burst of
  `limits.request_burst`. Beyond that the vault answers 429 with `Retry-After`, and the apps and
  `inkluse` wait that long and repeat the request.
- A backup of the vault needs both the database and the volume. Independently of that, a person
  can keep a copy of their own archive, files included, with `inkluse mirror`
  ([command-line.md](command-line.md#copies-and-checks)).
- When an archive reaches its quota, the vault answers 507 `quota_exceeded`, and the phone says
  that the archive is full, with how much it holds. An operator gives it more room with
  `inkluse operator quota`.
