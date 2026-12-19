# Identity providers as code

One file per identity provider that Keycloak brokers to. Today there is one: `wallet.json`, the wallet provider ([`wallet-oidc`](https://github.com/meddleware-hq/wallet-oidc): a person signs a short message with a
blockchain wallet and gets an OpenID Connect ID token with an opaque `sub`). The file is a Keycloak
[IdentityProviderRepresentation](https://www.keycloak.org/docs-api/latest/rest-api/index.html#IdentityProviderRepresentation) plus a list `identityProviderMappers`, read only by `realm/apply.py`.

**Opt in, never by accident.** A plain `python3 realm/apply.py` touches no identity provider, so the realm can be applied while the provider is not deployed.

```bash
python3 realm/apply.py --enable-idp wallet    # create or update the provider, its first-login flow and its mapper (idempotent)
python3 realm/apply.py --disable-idp wallet   # rollback: switch it off; nothing is deleted
```

## What the script needs

`--enable-idp wallet` reads these environment variables (a missing one stops the run, and nothing is created):

| Variable | Meaning |
| --- | --- |
| `WALLET_OIDC_ISSUER` | The provider's public origin, such as `https://wallet.meddleware.co.uk`. The browser opens `<it>/authorize`; the ID token's `iss` must equal it. |
| `WALLET_OIDC_INTERNAL_BASE` | What Keycloak calls for the token and the key set: the in-cluster Service, such as `http://wallet-oidc.auth.svc.cluster.local:8080`. |
| `WALLET_OIDC_CLIENT_SECRET` | The secret Keycloak presents as client `keycloak`. The provider's registry holds only its SHA-256. It never sits in git. |

`--disable-idp wallet` needs none of them. In the cluster, `k8s/scripts/keycloak-live.sh realm --enable-idp wallet` sets all three on the node.

## The settings, and why

| Setting | Value | Why |
| --- | --- | --- |
| `providerId`, `alias`, `displayName` | `oidc`, `wallet`, `Wallet` | Standard OpenID Connect federation: no Java, no custom Keycloak code. The alias is part of the broker endpoint `/realms/meddleware/broker/wallet/endpoint`, the one redirect address the provider's registry accepts. |
| `authorizationUrl` | `WALLET_OIDC_ISSUER` + `/authorize` | The browser's address. |
| `tokenUrl`, `jwksUrl` | `WALLET_OIDC_INTERNAL_BASE` + `/token`, `/jwks.json` | Keycloak's own calls stay inside the cluster. Keycloak accepts a plain-`http` address only when its host resolves to a private address (the realm requires TLS for external ones), so **the provider's Service must exist before you enable the provider**: otherwise the call fails with "requires secure connections". |
| `issuer` | `WALLET_OIDC_ISSUER` | Keycloak checks every ID token's `iss` against it. |
| `clientId`, `clientAuthMethod`, `clientSecret` | `keycloak`, `client_secret_basic`, from the environment | One of the two methods the provider's token endpoint accepts. |
| `pkceEnabled`, `pkceMethod` | `true`, `S256` | The provider refuses a request without PKCE S256. |
| `validateSignature`, `useJwksUrl` | `true`, `true` | ES256 ID tokens, checked against the provider's published key set; Keycloak refetches it on an unknown key id, which is what a key rotation relies on. |
| `disableUserInfo` | `true` | The provider has no userinfo endpoint. Its token response carries an opaque access token only because a broker refuses a response without one; the token authorises nothing. |
| `defaultScope` | `openid` | **Only `openid`.** The provider issues the `wallets` claim (chain and address) only to a client that asks for the `wallets` scope, and Keycloak never does, so a wallet address never reaches Keycloak: not in a user, an attribute, a federated identity, an event or a log. (The provider's registry may still allow `wallets` for the client; the integration test proves it is never requested.) |
| `storeToken`, `trustEmail` | `false`, `false` | No token is kept; no email arrives and none would be trusted. |
| `syncMode` | `IMPORT` | Attributes are copied once, when the user is created. |
| `hideOnLogin` | `false` | The provider is visible, so the key page offers the link "Sign in with your wallet" (`theme/meddleware/login/webauthn-authenticate.ftl`). Set it to `true` to keep the provider reachable only through `kc_idp_hint`. |
| `firstBrokerLoginFlowAlias` | `wallet-first-login` | Built by `apply.py`: **one step, create the user** (`idp-create-user-if-unique`). No review-profile page, no email, no password, and no step that links to an existing user. |
| `postBrokerLoginFlowAlias` | none | Nothing runs after the sign-in. |
| mapper `username-from-sub` | `oidc-username-idp-mapper`, template `w-${CLAIM.sub}` | The Keycloak username is `w-` plus the provider's opaque `sub` (which already starts `w_`, so `w-w_...`; Keycloak writes it in lower case). The same wallet is always the same user, and no name is an address. **No mapper copies the `wallets` claim or anything else into an attribute**, because none is requested. |

## What happens at the first sign-in, and what never does

1. The key page shows the link. It goes to Keycloak's broker login, then to the provider, then back to `/broker/wallet/endpoint` with a code.
2. Keycloak exchanges the code (client secret, PKCE), verifies the ES256 signature, and takes the ID token's `sub`.
3. First time: `wallet-first-login` creates a user named `w-<sub>` with a federated identity `wallet` whose `userId` is the provider's `sub`. No email, no name, no password.
4. Every later sign-in with the same wallet is the same Keycloak user.
5. **An existing Keycloak user is never linked automatically**, by username or by email: no such attribute is trusted. If a user called `w-<sub>` already exists but has no link (an administrator removed it), Keycloak refuses the sign-in ("User with username ... already exists") and links nothing. Linking a wallet to a person is an administrator's act.

## The acr rule

A wallet sign-in is **not** phishing-resistant. Keycloak gives a brokered sign-in `acr` `1`, even when the application asks for `phr` (`acr_values`, a required `acr` claim, or the client's default). It does not refuse the sign-in. So **every relying party must check `acr` itself** (the consoles do, by the identity contract) and must authorise by a role or a membership, never by "any user of the realm": a wallet user is an ordinary realm user with no roles and no membership. `integrations/wallet-brokering` in the workspace proves this against a real Keycloak.

## Rollback

`--disable-idp wallet` sets `enabled` to `false`: the link leaves the key page and the broker endpoint refuses. The provider, its flow, its mapper and every person's federated link stay, so enabling it again restores each person's access. To remove a person's link, use the admin API (`DELETE /users/{id}/federated-identity/wallet`).

## Comments in the file

JSON has no comments, so `wallet.json` explains itself in keys that start with `_comment`. `apply.py` removes them before it sends anything to Keycloak.
