# API

The field-level contract is the OpenAPI document. This page is the route
map. Command equivalents are in [CLI](CLI.md). Sample curls are in
[examples.sh](examples.sh).

| Document | Where |
| --- | --- |
| Spec source | `openapi/spec.yaml` |
| Scalar UI | `GET /docs` |
| Spec JSON | `GET /openapi` |
| Spec YAML | `GET /docs/openapi.yaml` |

`just docs` prints those URLs for a server on port 8080.

## Who can call what

`/api` management routes and `/ciba` need `Authorization: Bearer` with a
client-credentials token whose scope contains `management`. `atrium-cli
init` writes that client into `management.client_id` and
`management.client_secret`. The server inserts the client on startup
when the id is missing.

A user access token calls `/api/me`. It cannot call the management
routes. Dynamic registration drops the `management` scope. A
client-credentials request can only receive scopes already stored on
the client.

`GET /api/backup` and `POST /api/restore` move the durable directory.
The document version is `1`. It includes users (with ids and password
hashes), clients (with secrets), organizations, consents, scopes,
resources, webhooks, social identities, push devices, pairwise
subjects, and signing keys. It does not include sessions, access
tokens, refresh tokens, or authorization codes. `?dry_run=true` writes
nothing. `?force=true` is required when the server already has a user
or a client other than the management client. A restore that includes
signing keys replaces the key set and the live JWKS. Pairwise subjects
match only when `oidc.pairwise_salt` is the same value that produced
them. The salt is not in the file.

`GET /api/users?username=` is an exact username match. `DELETE /api/users/{id}` removes the account and the rows that reference it. `POST /api/users/{id}/password/reset-email` mails a reset link and returns 409 when the account has no password. A client with `skip_consent` does not stop on `/consent` unless the request sends `prompt=consent`. A client created at `POST /oauth/register` cannot set `skip_consent` and does not skip `/consent`.

`POST /api/users/import` and `GET /api/users/export` move accounts.
The body is `{ "mode": "create", "users": [ ... ] }`. `mode` may be
`upsert`. A row sets `password` or `password_hash`, not both. A hash
is stored when the server hasher accepts it: bcrypt, argon2id, or
`Recognizes` on the hasher from `internal/hashalgo/algo.go`.
`migration_pending` with neither password stores an empty hash. That
row cannot also carry a hash. Backup restore uses the same rule.
`?dry_run=true` writes nothing. Export omits secrets unless
`include_secrets=true`. Sessions and tokens are not in the file.

Public account routes are `POST /api/account/register`,
`POST /api/account/password/forgot`, `POST /api/account/password/reset`,
and `POST /api/account/email/verify`.

`GET /health` needs no token. `GET /version` needs no token. A local
build returns `{"version":"dev"}`. A release build adds `commit` and
`date`.

Push-device registration is separate from `/oauth/device`. It is off
unless `push.enabled` is true. See [Push devices](PUSH.md).
AAuth discovery is separate from these routes. It is off unless
`aauth.enabled` is true. See [AAuth](AAUTH.md).

## OAuth and OIDC

| Method | Path | Role |
| --- | --- | --- |
| GET, POST | `/oauth/authorize` | Authorization endpoint |
| GET | `/oauth/oob` | Combined-code helper |
| POST | `/oauth/token` | Token endpoint |
| POST | `/oauth/password-code` | Confidential password to an authorization code |
| POST | `/oauth/revoke` | Revoke a token (RFC 7009) |
| POST | `/oauth/introspect` | Introspect a token (RFC 7662) |
| POST | `/oauth/register` | Dynamic client registration |
| POST | `/oauth/device` | Device authorization |
| POST | `/oauth/par` | Pushed authorization request |
| POST | `/oauth/bc-authorize` | CIBA backchannel authentication |
| GET, POST | `/oauth/logout` | RP-initiated logout |
| GET | `/.well-known/openid-configuration` | OIDC discovery |
| GET | `/.well-known/oauth-authorization-server` | Authorization server metadata |
| GET | `/oidc/jwks` | Tenant and application signing keys |
| GET | `/oidc/userinfo` | UserInfo |
| GET, POST | `/login/migrate` | Email code for a migrated user with no password |
| POST | `/login/migrate/resend` | Send another code |
| GET, POST | `/login/migrate/password` | Forced password after the code |
| POST | `/api/users/{userID}/migration-notice` | Mail the sign-in notice, without a code |

`GET /oidc/jwks` is the only JWKS document. Its `keys` array holds the
tenant RSA and EC signing keys and the public half of every application
keypair. `POST /api/clients/{clientID}/secret` replaces the client secret and
returns the new secret once. The previous secret stops working
immediately. The management client cannot be reset here.

`POST /api/clients/{clientID}/keys` creates the first RSA
keypair for an application and returns the private PEM once.
`POST /api/clients/{clientID}/keys/rotate` retires that key for
`oidc.key_retain` and creates the next one. Both routes need a
management token. The management client cannot have one of these keys.
The client's `jwks_uri` is `/oidc/jwks`. `jwks` on the client is only
that application's public keys, so a signature is checked against its
own key.

`POST /oauth/token` accepts these `grant_type` values when the client
allows them:

| Grant | `grant_type` |
| --- | --- |
| Authorization code | `authorization_code` |
| Client credentials | `client_credentials` |
| Refresh | `refresh_token` |
| Device code | `urn:ietf:params:oauth:grant-type:device_code` |
| CIBA | `urn:openid:params:grant-type:ciba` |
| Token exchange | `urn:ietf:params:oauth:grant-type:token-exchange` |
| Opaque to JWT | `urn:atrium:params:oauth:grant-type:opaque-to-jwt` |
| Password | `password` |
| JWT bearer | `urn:ietf:params:oauth:grant-type:jwt-bearer` |

The default discovery list includes every grant above except `password`
and the JWT bearer grant. The JWT bearer grant is advertised only when
`xaa.enabled` is true. See [Cross-app access](XAA.md).

The opaque-to-JWT grant sends `subject_token`, the opaque access token
this client already holds. `token` is accepted as the same field.
`claims` is a JSON object. Each value is a string, number, or boolean.
Reserved claims (`sub`, `iss`, `aud`, `exp`, `scope`, `org_id`, and the
rest of that set) are rejected. The JWT keeps the opaque token's
scopes, organization, and expiry. The opaque token stays valid.

`atrium-cli client master` creates a client that includes `password`.
The password grant sends the identifier in `username`. CIBA on this
server is poll mode. A token exchange has to present an access token
this client already holds. The new scope stays inside that token's
scope.

`POST /oauth/password-code` is not the password grant. A confidential
client authenticates with HTTP Basic and sends JSON `username`,
`password`, `client_id`, `redirect_uri`, `code_challenge`,
`code_challenge_method` (`S256` only), and `scope`. `username` is the
same identifier as the login form. `client_id` must match the
authenticated client, and `redirect_uri` must already be registered.
Public clients are rejected. The client must require DPoP-bound access
tokens (`dpop_bound_access_tokens`). The response is `{"code":"..."}`
with no access or refresh token. The code uses
`security.authorization_code_lifetime`, is single-use, and is bound to
that client, redirect, and S256 challenge. Redeem it at `/oauth/token`
with the verifier and a DPoP proof.

Password checks, migration accounts, disabled accounts, and failed-login
recording follow the browser login. Five failures in 15 minutes still
raise the bruteforce event. `security.mfa.required`, or an authenticator
already enrolled on the account, returns 403 `mfa_required` and no code.
This route does not accept a TOTP code and does not grant `step_up`. A
client that still needs consent returns 403 `interaction_required`.
Passwords disabled returns the same error. `migration_required` means
the account has to set a password in the browser.

Refresh still rotates the refresh token and revokes the family when a
used refresh token is presented again. The DPoP key stays put unless
one request proves both keys. `DPoP` is signed by the current key and
includes `dpop_jkt`, the RFC 7638 thumbprint of the new public key
(`crv`, `kty`, `x`, and `y` only). `DPoP-Bind` is signed by the new key
and includes `prev_jkt`, the thumbprint of the current key. Both proofs
are `typ` `dpop+jwt` for `POST` and `htu` of the token endpoint. The
public issuer plus `/oauth/token` is accepted when it differs from the
internal host. The new access and refresh tokens are bound to the new
key. A refresh token sent with only a new key is rejected and is not
revoked. An unbound refresh token cannot pick up a key on refresh.

With `xaa.enabled` on, token exchange accepts
`requested_token_type` `urn:ietf:params:oauth:token-type:id-jag`.
`subject_token` is an ID token from this server and `audience` is the
resource authorization server. The JWT bearer grant then accepts that
assertion. Neither response includes a refresh token.

A client can register `urn:ietf:wg:oauth:2.0:oob` or
`urn:ietf:wg:oauth:2.0:oob:auto` instead of an HTTP callback. The request
must use `response_type=code` and PKCE `S256`. After sign-in the server
returns an HTML page that shows the code. The token request sends that
same `redirect_uri` with the pasted code and `code_verifier`. `atrium-cli
flow paste` prints the URL and reads the code.

When `security.oob_helper` is true, `GET /oauth/oob` is the helper page
from draft-richer-oauth-oob-authcode. Register that URL as a normal
redirect URI. The authorization response is still a redirect, with `code`
and `state` on the query string. The page shows one combined value. The
draft names an HKDF info parameter and does not assign its bytes. This
server uses the ASCII string `draft-richer-oauth-oob-authcode`. With the
flag off, the path returns 404.

An authorization request may include `requested_actor`, the client id
of an agent registered on this server. That request requires PKCE
`S256`. The consent screen names the agent and is shown on every such
request. The token request then includes `actor_token`, an access token
this server already issued to that agent. The access token is a JWT
(`typ` `at+jwt`) even when the server default is opaque. `sub` is the
user, `aud` is the resource or the issuer, `client_id` and `azp` are the
calling client, and `act` is `{"sub":"<agent client id>"}`. A code
without `requested_actor` rejects `actor_token`.

JWT access tokens from every grant use that same profile. `aud` is the
`resource` parameter when the request sends one, and the issuer
otherwise.

`POST /oauth/introspect` is for confidential clients. A client sees its
own tokens, tokens whose resource is that client, or every token when
it is the management client. Anyone else gets `{"active":false}`.

Authorize `response_type`:

| Response type | Returns |
| --- | --- |
| `code` | Authorization code |
| `token` | Access token |
| `id_token` | ID token |
| `code id_token` | Code and ID token |
| `code token` | Code and access token |
| `code id_token token` | All three |
| `id_token token` | ID token and access token |
| `none` | No token, `state` only |

`response_mode=fragment` on a code-only success puts `code`, `state`,
and `iss` in the fragment. An omitted mode and `response_mode=query`
keep the code in the query string and add `#_`. `form_post` is
unchanged. Implicit and hybrid responses stay in the fragment when
`response_mode` is omitted. Error redirects already honor `fragment`.

ID tokens and UserInfo are signed. They are encrypted as a nested JWE
only when the client sets the encryption algorithms and publishes an
RSA key. Access tokens stay unencrypted. A client with `subject_type:
pairwise` receives a sector subject. See [Configuration](CONFIG.md).

## Browser

| Method | Path | Role |
| --- | --- | --- |
| GET, POST | `/login` | Password form |
| POST | `/login/passkey/begin` | Start passkey sign-in |
| POST | `/login/passkey/finish` | Finish passkey sign-in |
| POST | `/login/mfa` | TOTP step |
| GET | `/login/social/{id}` | Start social login |
| GET | `/login/social/{id}/callback` | Finish social login |
| GET, POST | `/register` | Self-service signup |
| GET, POST | `/consent` | Consent |
| GET, POST | `/organization` | Choose an organization |
| GET, POST | `/forgot`, `/reset` | Password reset pages |
| GET | `/verify-email` | Email confirmation page |
| GET, POST | `/device` | Device-code approval |
| GET | `/mfa/enroll` | TOTP enrollment |
| POST | `/mfa/enroll/verify` | Confirm enrollment |
| GET | `/branding/assets/{name}` | One branding file |

`/organization` appears when organizations are on. A first-party client
sees it when the request did not name an organization and the signed-in
user has more than one membership. A dynamically registered client sees
the consent screen first. Consent for the requested baseline scopes is
required and is not skipped. Each optional catalog scope is one checkbox,
clear by default. The organization page comes next, including when that
user has exactly one membership. That organization is shown selected, and
the user confirms it. A registered client whose user has no membership
sees a short explanation and returns to the application with
`error=access_denied`. Declining consent or cancelling the organization
page does the same, and `state` is preserved.

The access token records exactly one organization in `org_id`, plus
`org_slug` and `org_role`. The role is `member` or `admin`. That
`org_id` does not change for the life of the token. To use another
organization, the client starts a new authorization request.
`prompt=login` asks the user to sign in again. `prompt=select_account`
shows the organization list again even when the request already names
one. A client that is itself bound to an organization does not show
the list. See [Configuration](CONFIG.md).

## Account API

User token:

```
GET    /api/me
PATCH  /api/me
POST   /api/me/password
POST   /api/me/email/send
GET    /api/me/sessions
DELETE /api/me/sessions/{sid}
GET    /api/me/refresh-tokens
DELETE /api/me/refresh-tokens/{id}
GET    /api/me/activity
GET    /api/me/login-analytics?window=720h
GET    /api/me/consents
DELETE /api/me/consents/{clientID}
GET    /api/me/passkeys
POST   /api/me/passkeys/register/begin
POST   /api/me/passkeys/register/finish
PATCH  /api/me/passkeys/{passkeyID}
DELETE /api/me/passkeys/{passkeyID}
```

`DELETE /api/me/consents/{clientID}` removes that application's consent
and revokes its access and refresh tokens. The same removal is
`DELETE /api/consents?user_id=&client_id=` for a management client, and
the browser page `GET /profile` for the signed-in user.

`/profile` also changes the password, sends a verification email, turns
off an authenticator after a valid code, enrolls and revokes passkeys, and
signs out other browsers. The current browser has no sign-out button on
that list. Passkey login skips TOTP and marks the session MFA-verified.

`window` is a Go duration. The default is 30 days (`720h`).

`GET /api/me` returns `user_metadata`, a string map you own.
`PATCH /api/me` merges that map. A string sets one key, and `null`
deletes one key. Leave `user_metadata` out and the map stays as it is.
The stored JSON must stay within 16 KiB and 50 keys. This route does
not return `attributes`. It rejects `attributes`, `disabled`, and
`email_verified`.

## Operator console

`/dashboard` is the browser for the management API. It is mounted only when
`dashboard.enabled` is true. Sign in with `POST /dashboard/session` and the
management client id and secret. The session is an HttpOnly cookie on
`/dashboard`. Calls then go to `/dashboard/api/*`, which uses that session
and the same handlers as `/api`. `PUT /dashboard/api/config` writes
`config.yaml` and does not apply the new file until the process restarts.

## Management API

Clients, users, and tokens:

```
GET    /api/clients
POST   /api/clients
GET    /api/clients/{id}
PUT    /api/clients/{id}
DELETE /api/clients/{id}

GET    /api/users
POST   /api/users
GET    /api/users/{id}
PATCH  /api/users/{id}
POST   /api/users/{id}/password
POST   /api/users/{id}/mfa/enable
POST   /api/users/{id}/mfa/verify
GET    /api/users/{id}/mfa/status
POST   /api/users/{id}/mfa/disable
GET    /api/users/{id}/passkeys
POST   /api/users/{id}/passkeys/register/begin
POST   /api/users/{id}/passkeys/register/finish
PATCH  /api/users/{id}/passkeys/{passkeyID}
DELETE /api/users/{id}/passkeys/{passkeyID}
GET    /api/users/{id}/sessions
DELETE /api/users/{id}/sessions/{sid}
GET    /api/users/{id}/activity
GET    /api/users/{id}/login-analytics

GET    /api/tokens
POST   /api/tokens/{id}/revoke
GET    /api/refresh-tokens
POST   /api/refresh-tokens/{id}/revoke

POST   /api/devices/approve
POST   /api/devices/lookup
POST   /api/devices/consent/approve
POST   /api/devices/deny
```

`POST /api/devices/approve` is a management client-credentials call
(`scope` contains `management`). Body is JSON
`{"user_code","user_id"}`. It marks a pending RFC 8628 device grant
approved for that Atrium user so `POST /oauth/token` with
`grant_type=urn:ietf:params:oauth:grant-type:device_code` can issue
tokens. Repeating the same `user_code` and `user_id` returns 200.
A missing code or user is 404. An expired grant is 400
`expired_token`. A denied grant, or a grant already approved for a
different user, is 409. This is not the browser page `POST /device`.
Onboarding still uses this call. It does not record scope consent or
the approving browser session.

The hosted device page uses three other management calls. Each one
requires the same client-credentials token, sends `Cache-Control:
no-store`, and never returns `device_code`, tokens, or other secrets.
A browser or user access token is rejected.

`POST /api/devices/lookup` reads a grant by `{"user_code"}`. The 200
body is `user_code`, `client_id`, `client_name`, `scopes` (each with
`name`, `label`, `description`, and `optional`), `status`, and
`expires_at` in RFC3339. An unknown code is 404 `not_found`. An expired
grant is 400 `expired_token`.

`POST /api/devices/consent/approve` body is `user_code`, `user_id`,
and at least one of `access_token`, `refresh_token`, or `session_id`.
`optional_scopes` lists the optional scopes the user opted into.
`token_vault` is granted only when it is in that list. The 200 body is
`status` `approved`, `user_code`, `client_id`, and the granted `scopes`.
Atrium resolves the browser session from `access_token`, then
`refresh_token`, then `session_id`. The session must be active, belong
to `user_id`, and satisfy MFA and password-pending rules. That session
and its auth time are stored, and the session records the client.
An expired or unknown token is skipped in that order. A token for a
different user, or a token whose own session fails those checks, is
403 `access_denied` and does not fall through.

`POST /api/devices/deny` takes the same identity fields. The 200 body
is `status` `denied`, `user_code`, and `client_id`.

For both consent calls, a disabled user is 403 `access_denied`. A grant
that is not pending, including a repeated or concurrent decision, is
409 `invalid_grant`. Scope changes and the status change are one
pending-only update. The approval queue moves only when that update wins.

`device.verification_uri` sets `verification_uri` on `POST /oauth/device`
and `device_verification_uri` in discovery. See [Config](CONFIG.md).

Access-token and refresh-token lists use a public id and omit the
secret. `POST /oauth/revoke` still takes the bearer the client holds.
`POST /api/tokens/{id}/revoke` takes the id from the list.

`attributes` is a string map you set for the person.
`user_metadata` is a string map the person can edit from `/api/me`.
`POST /api/users` stores either map when you send it.
`PATCH /api/users/{id}` merges a map when you send it. A string sets
one key, and `null` deletes one key. A map you leave out stays as it
is. Each stored JSON object must stay within 16 KiB and 50 keys.
Import and backup carry both maps. `GET /api/users/{id}` returns both.
`GET /api/me` returns only `user_metadata`.

Scopes, resources, and consents:

```
GET    /api/scopes
POST   /api/scopes
GET    /api/scopes/{name}
DELETE /api/scopes/{name}

GET    /api/resources
POST   /api/resources
GET    /api/resources/{uri}
PUT    /api/resources/{uri}
DELETE /api/resources/{uri}
GET    /api/resources/{uri}/scopes

GET    /api/roles
POST   /api/roles
GET    /api/roles/{id}
PATCH  /api/roles/{id}
DELETE /api/roles/{id}
PUT    /api/roles/{id}/scopes

POST   /api/users/{id}/roles
DELETE /api/users/{id}/roles
POST   /api/users/{id}/scopes
DELETE /api/users/{id}/scopes
GET    /api/users/{id}/access

GET    /api/consents
DELETE /api/consents
```

`GET /api/consents` takes `user_id`, `client_id`, or both. `user_id` lists
that person's consents. `client_id` alone lists every consent for that
application. Both together keep the person's rows for that application.

A role is a name plus scopes that already exist on an API resource.
Assign that role to a user, or assign one resource scope directly.
Leave `org_id` empty and the grant is on every token. Set `org_id`
and the grant is only on tokens for that organization. `PUT` replaces
the role's scopes. `management` cannot be granted this way.

A user token starts from the scopes the client asked for. An empty
request means every scope registered on the client. Scopes the client
is not registered for are rejected. `openid`, `profile`, `email`,
`address`, `phone`, and `offline_access` stay when the client has
them. Every other scope stays only when the user holds it for this
token. Holdings are the global grants plus, when the token has an
organization, the grants for that organization. A client-credentials
token is unchanged. A redeemed ID-JAG keeps the scopes named in that
grant. A new token drops a permission you removed. An
access token that was already issued keeps its scopes until it
expires. `GET /api/users/{id}/access` returns the stored grants. It
does not invent extra permissions.

Organizations, webhooks, audit, analytics, CIBA, and keys:

```
GET    /api/orgs
POST   /api/orgs
GET    /api/orgs/{orgID}
PATCH  /api/orgs/{orgID}
DELETE /api/orgs/{orgID}
POST   /api/orgs/{orgID}/domains
GET    /api/orgs/{orgID}/members
POST   /api/orgs/{orgID}/members
DELETE /api/orgs/{orgID}/members/{userID}
PATCH  /api/orgs/{orgID}/members/{userID}
```

`POST /api/orgs` takes `name`, `slug`, optional `domains`, and optional
`logo_url`. `logo_url` is an absolute http or https URL. The organization
picker shows that image. An empty `logo_url` shows the first letter of
the name on a colored ground. The color is chosen from the name, so it
stays the same each visit. `PATCH /api/orgs/{orgID}` changes `name`,
`slug`, and `logo_url`. Omitted fields stay as they are. An empty
`logo_url` clears the logo.

These routes use the same management client-credentials token as the
rest of `/api` (`scope` contains `management`). `org.enabled` must be
true. A management client whose own `org_id` is set may act only on
that organization. Errors are JSON
`{"error":"<code>","error_description":"<text>"}`.

`{userID}` and the `user_id` body field are Atrium `users.id`. Callers
that store an external auth id should pass that same value. It is not
a username or email.

`POST /api/orgs/{orgID}/members` body is `user_id` and optional `role`.
An empty `role` is stored as `member`. `admin` and `member` are the
only roles. The success body is
`{"org_id","user_id","role"}` with status 201.

`PATCH /api/orgs/{orgID}/members/{userID}` body is
`{"role":"admin"|"member"}`. The role is required and must be exactly
`admin` or `member` (no other spelling, and an empty role is not
defaulted). Status 400 uses `invalid_request` and
`error_description` `role must be member or admin`, including invalid
JSON as `Invalid request body`. Status 404 `not_found` is
`organization not found` when the organization is missing or deleted,
and `member not found` when that user is not a member. Setting the
current role is status 200 with the same body as create. A role change
does not revoke tokens. The next issued access token and `userinfo`
read the new role. An access or ID token that was already issued keeps
the previous `org_role` until `exp`. Removing or demoting the last
admin is allowed, including removing the last member.

`DELETE /api/orgs/{orgID}/members/{userID}` removes the membership and
revokes that user's refresh tokens, access tokens, and authorization
codes for this organization. The user no longer sees the organization
in the selector and cannot be granted a new token for it. Status 204
has an empty body. Repeating the delete, or deleting a user who is not
a member, is also 204 when the organization exists. An unknown or
already deleted organization is 404 `not_found` /
`organization not found`. This call does not delete that user's
org-scoped role or scope grants, so adding the user again keeps them.
Browser sessions have no organization column and stay valid.

`DELETE /api/orgs/{orgID}` soft-deletes the organization. The row stays,
with `deleted_at` set, so a second `DELETE` of the same id can return
204 instead of 404. The slug is rewritten to a tombstone
(`retired` plus the letters and digits of the id) and email domains
are removed, so both can be used by a new organization. The new
organization has a new id. `GET`, list, and the login organization
selector omit the deleted organization. `GET` by the old id or the old
slug is 404 `not_found` / `organization not found`. `DELETE` of an id
that never existed is that same 404. `DELETE` of an id that was
already deleted is 204 with an empty body. `DELETE` by slug addresses
whatever live organization currently owns that slug. After the slug
has been released, `DELETE` by the old slug is 404 unless a new
organization has taken it, in which case that new organization is
deleted. Callers that need the repeat delete to stay 204 must send
the organization id.

Org delete also removes memberships, org-scoped role grants, and
org-scoped scope grants. It revokes every refresh token and access
token for the organization and marks its authorization codes used.
Audit rows are kept. A client whose `org_id` points at the deleted
organization keeps that binding, so it does not become able to mint
tokens for every organization; token issuance for that organization
fails. Browser sessions are not revoked. The organization disappears
from the selector. A password or client-credentials grant that names
the deleted id is 400 `invalid_request` / `unknown organization`.
A grant for a removed member is 400 `access_denied` /
`user is not a member of the organization`. A refresh of a revoked
token is 400 `invalid_grant` / `Refresh token revoked`. Exchange of
an authorization code that delete marked used is 400 `invalid_grant`
/ `Authorization code already used`. If a refresh token or code for
that organization were still unused, issuing the access token is
400 `invalid_grant` / `organization is not available`. `userinfo` of
a revoked access token is 401 `invalid_token` /
`Token expired or revoked`. Introspection of a revoked token, a
deleted organization, or a removed member is `{"active":false}`.
An access token that this server did not revoke, and a JWT checked
only by signature, can still be accepted by another verifier until
`exp`.

A caller that looks up an organization by the freed slug after delete
can find a newer organization that reused the slug. Store the id if
the two must stay distinct.

```

GET    /api/webhooks
POST   /api/webhooks
GET    /api/webhooks/{id}
PATCH  /api/webhooks/{id}
DELETE /api/webhooks/{id}
POST   /api/webhooks/{id}/test

GET    /api/audit
GET    /api/analytics/logins
GET    /api/keys
POST   /api/keys/rotate

GET    /api/ciba/pending
POST   /api/ciba/{id}/approve
POST   /api/ciba/{id}/deny
```

`atrium-mobile` calls `GET /ciba/pending`, `POST /ciba/approve`, and
`POST /ciba/deny`. Its `status` command calls `GET /health`.

Webhook deliveries are `POST` JSON. `X-Webhook-Signature` is `sha256=`
plus the hex HMAC-SHA256 of the timestamp, a dot, and the raw body, using
the webhook secret.
`X-Webhook-Timestamp` is the unix time. `X-Webhook-Event` is the event
name. `*` subscribes to every event. Events include `login`,
`login_failed`, `logout`, `sso_session_triggered`,
`bruteforce_detected`, `forgot_password`, `change_password`,
`password_reset`, `user_registered`, `email_verified`, and
`user_disabled`. The server returns the response, then delivers the
event. A failed delivery is retried for about 10 minutes. A delivery
error is logged and does not change that response.
`POST /api/webhooks/{id}/test` still waits for the receiver and sends
`webhook.test`.

`GET /api/keys` lists the same keys published in `GET /oidc/jwks`: key
id, algorithm, type, and whether the key is active, retiring, or
expired. Application keys include `client_id`. It does not return
private keys. `POST /api/keys/rotate` retires the active tenant RSA and
EC keys and returns the new key ids. Private keys stay in SQL. See
[Infrastructure](INFRA.md).

## Errors

Protocol errors use the OAuth shape:

```json
{
  "error": "invalid_request",
  "error_description": "what went wrong"
}
```

The OpenAPI document lists status codes per route.

## Related

[CLI](CLI.md) calls these routes.
[Configuration](CONFIG.md) is the issuer and client policy behind them.
