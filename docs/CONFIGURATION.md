# Configuration

How to configure TIDE: the settings in `.env`, the certificates in `certs/`, single sign-on with Keycloak, and users and roles.

[← Back to the README](../README.md)

**Contents:** [Settings (`.env`)](#settings-env) · [Certificates](#certificates) · [Single sign-on with Keycloak](#single-sign-on-with-keycloak) · [Users, roles and sign-in](#users-roles-and-sign-in) · [Integrations](#integrations)

---

## Settings (`.env`)

TIDE reads its settings from `.env`, next to `docker-compose.yml`. Start from `.env.example`. After changing a setting, apply it with:

```bash
docker compose up -d
```

### Required

| Setting | What it does |
|---------|--------------|
| `TIDE_VERSION` | The TIDE image tag to run, for example `6.1.4`. |
| `APP_URL` | The address people open TIDE at, for example `https://tide.example.local`. Single sign-on starts and ends here: someone who opens TIDE at another address (an IP address, another name) is taken here to sign in. Sign-in cookies are marked secure when it starts with `https://`. |
| `SESSION_SECRET` | A long random string that signs sign-in sessions. TIDE will not start without it. Changing it signs out everyone using a TIDE account. Make one offline with `openssl rand -base64 48`. |

### First start

| Setting | What it does |
|---------|--------------|
| `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_PASSWORD` | The first administrator, created only when TIDE starts with no users at all. If not set, the account is `admin` / `TIDEadmin`: change that password straight after signing in. |

### Single sign-on

Only needed if you use Keycloak. See [Single sign-on with Keycloak](#single-sign-on-with-keycloak). These lines are read once: the first time TIDE starts with them set, it makes them the **Keycloak** integration, and after that you manage Keycloak in TIDE and the lines are not read. Diagnostics says if they still differ from the integration.

| Setting | What it does |
|---------|--------------|
| `KEYCLOAK_URL` | Keycloak's address as people's browsers reach it. |
| `KEYCLOAK_INTERNAL_URL` | Keycloak's address as the TIDE container reaches it, if different (for example a Docker service name). |
| `KEYCLOAK_REALM` | The realm TIDE signs people in with. Default `tide`. |
| `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET` | The TIDE client in that realm and its secret. Default client `tide-app`. |
| `KEYCLOAK_PASSWORD_GRANT_CLIENT_ID`, `KEYCLOAK_PASSWORD_GRANT_CLIENT_SECRET` | Optional. A Keycloak client that lets people type their single sign-on password into TIDE's own sign-in form. Without it, TIDE tries the client above. |
| `SSL_VERIFY` | Whether TIDE checks Keycloak's certificate when signing people in, until Keycloak is an integration (then its **Verify TLS certificate** box does). Default `true`. |

### Optional

| Setting | What it does |
|---------|--------------|
| `BACKUP_PATH` | The host folder backups are saved in (default `backups/` next to `docker-compose.yml`). Another disk is better: a backup on the same disk as `data/` won't survive that disk failing. See [Scheduled backups](OPERATIONS.md#scheduled-backups). |
| `RULE_LOG_PATH` | A host folder that receives a copy of each daily rule-log export. They are always written to `data/log/rules/` as well. See [Rule-log export](OPERATIONS.md#rule-log-export). |
| `ELASTIC_APM_ENABLED` and the other `ELASTIC_APM_*` settings | Send TIDE's own performance traces to an Elastic APM server. `.env.example` turns this on; set `ELASTIC_APM_ENABLED=false` if you have no APM server. |
| `CSP_MODE` | `report-only` makes browsers only report what TIDE's Content-Security-Policy refuses, in **Settings → Diagnostics**, instead of blocking it. Use it only while something the policy blocks stops TIDE working, until a release fixes it. Default `enforce`. |
| `ELASTIC_VALIDATOR_KEEP` | `false` starts Elastic's validator afresh for every rule it checks, instead of keeping it running while TIDE is in use (it stops by itself after 15 minutes with nothing to check). Only if the kept validator misbehaves, until a release fixes it: each check then takes a few seconds longer. Default `true`. |
| `TIDE_SYNC_PARALLEL` | How many things a rule sync asks Kibana and Elasticsearch at once, from `1` to `16`. Default `4`. `1` asks one thing after another, as earlier releases did: use it if your Kibana struggles while a sync runs, or sits behind a proxy that limits how many requests it takes at once. A higher number only helps where Kibana answers slowly and has room to answer more at a time. |
| `TIDE_DUCKDB_MEMORY_LIMIT` | How much memory each of TIDE's open databases may hold, such as `1GB`. Default `512MB`. A database that needs more stops the request with an out-of-memory error ([D566](ERRORS.md#d566)). Each open database (TIDE's own and each client's) has this much, so leave the host room for all of them: **Settings → Diagnostics → Memory** shows the host's memory, what TIDE uses and each open database against its limit. |
| `AUTH_DISABLED` | `true` turns sign-in off entirely. Only for isolated testing; never on a live install. |

Your SIEMs, OpenCTI, GitLab and Keycloak instances are not set in `.env`. They are added in TIDE itself: see [Integrations](#integrations).

---

## Certificates

TIDE uses three files in the `certs/` folder next to `docker-compose.yml`:

| File | Used for |
|------|----------|
| `server.crt`, `server.key` | The certificate and key the `tide-nginx` container presents to browsers on port 443. Use a certificate whose name matches `APP_URL`. |
| `ca.crt` | Your organisation's CA certificate, which TIDE trusts for its outgoing connections. It must exist: if you have no internal CA, copy `server.crt` to `ca.crt`. |

### Checking your integrations' certificates

Every SIEM, OpenCTI connector, GitLab and Keycloak entry in TIDE has its own **Verify TLS certificate** box.

- **Off (the default):** TIDE connects without checking the certificate. This suits a standalone network with self-signed certificates.
- **On:** the integration's certificate must come from a public CA or from the CA in `certs/ca.crt`.

A GitLab's box also covers every project linked to it on a client's page.

Use **Test connection** on the integration's form to try a setting before saving it.

### When a certificate is refused

TIDE checks certificates as strictly as current browsers do. **Test connection** says why a certificate was refused:

| Message | What to do |
|---------|------------|
| Not signed by a CA TIDE trusts | Save the CA that signed it as `certs/ca.crt`, then run `docker compose up -d`. |
| The CA certificate lacks extensions (for example *CA cert does not include key usage extension*) | Your CA was created without fields that TLS now requires. Reissue it with `basicConstraints = critical, CA:TRUE` and `keyUsage = critical, keyCertSign, cRLSign`, then reissue the server certificate from it. |
| Does not name this host | The server certificate must list the exact host name (or IP address) used in the integration's URL under *Subject Alternative Name*. |
| Outside its validity dates | Renew the certificate. |

`SSL_VERIFY` in `.env` covers only Keycloak sign-in from `.env`, not your integrations. Once Keycloak is an integration, its own box applies.

---

## Single sign-on with Keycloak

TIDE always has its own accounts. Keycloak adds single sign-on alongside them: the sign-in page then offers **Sign in with SSO**.

### 1. Create the client in Keycloak

In your realm, create an **OpenID Connect** client for TIDE:

| Keycloak setting | Value |
|------------------|-------|
| Client ID | `tide-app` (or your own, set as `KEYCLOAK_CLIENT_ID`) |
| Client authentication | **On** (a confidential client). Copy its secret into `KEYCLOAK_CLIENT_SECRET`. |
| Standard flow | **On** |
| Valid redirect URIs | `<APP_URL>/auth/callback`, for example `https://tide.example.local/auth/callback` |
| Valid post logout redirect URIs | `<APP_URL>/login*` |
| Web origins | `<APP_URL>` |
| Direct access grants | Optional. Turn on to let people sign in with their Keycloak password through TIDE's own sign-in form. |

### 2. Send group membership in the token

TIDE gives people their roles from their Keycloak groups (see [Give roles from Keycloak groups](#give-roles-from-keycloak-groups)), so Keycloak has to send the groups, from every client TIDE signs people in through:

1. In Keycloak, open **Client scopes** and **Create client scope**: name it `groups`, type **Default**, protocol **OpenID Connect**, and save.
2. On its **Mappers** tab, click **Configure a new mapper** and choose **Group Membership**. Name it `groups`, set **Token Claim Name** to `groups`, and turn on **Add to ID token** and **Add to access token**. **Full group path** can be on or off: TIDE matches a group by its own name and by its path. Save.
3. Open **Clients**, then TIDE's client (`tide-app`), its **Client scopes** tab, and **Add client scope**: choose `groups` and add it as **Default**.
4. If people type their Keycloak password into TIDE's own form through a separate password-grant client (`KEYCLOAK_PASSWORD_GRANT_CLIENT_ID`, for example `admin-cli`), add `groups` to that client the same way. Without it, a first sign-in through the form carries no groups, so the new account gets no start.

Keycloak sends no `groups` at all for someone in no group, which TIDE reads as no groups. Realm roles are sent without a mapper, but only from a client with **Full scope allowed** on (Keycloak's own `admin-cli` has it off), so map groups rather than realm roles when people use TIDE's form.

### 3. Tell TIDE about Keycloak

In **Settings → Management → Integrations**, click **Add integration** and choose **Keycloak**. Enter its **Address** (as people's browsers reach it), the **Internal address** if the TIDE container reaches it at a different one, the **Realm**, the **Client ID** and the **Client secret**, and a **Password-grant client** if people should type their Keycloak password into TIDE's own sign-in form. Saving checks that the realm answers, so a mistake can't stop everyone signing in.

Or set `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET` in `.env` (and `KEYCLOAK_INTERNAL_URL` if the container reaches Keycloak at a different address), then run `docker compose up -d`: the first start makes them the Keycloak integration, first in the list, and from then on you manage it in TIDE.

There is one Keycloak integration, the one TIDE signs people in with. If you delete it, sign-in uses the Keycloak settings in `.env` again, and the next start makes the integration from them again.

### How TIDE treats single sign-on users

- **First sign-in creates the account.** Keycloak's **Role mapping** (below) gives it its start: a starting role, and the clients a mapping names. With no client named, the person is on no client yet: Home tells them so, and an admin adds them to one.
- **After that, TIDE decides.** An admin adds people to clients and sets their roles in TIDE (a client's **Assigned users**, or Management → Users), and later sign-ins don't change them.
- **Platform Admin** is only ever granted in TIDE (Management → Users), never from Keycloak.
- **Matching existing accounts.** A person is matched to an existing TIDE account by their Keycloak ID, then username, then email. Accounts that are only TIDE accounts are never linked to single sign-on automatically.

### Give roles from Keycloak groups

In **Settings → Management → Integrations**, open the **⋮** on the Keycloak card and choose **Role mapping**. Each mapping gives everyone in a Keycloak group or realm role a starting role (Admin, Engineer or Analyst): for example `analyst-l1`, `analyst-l2` and `analyst-l3` each to Analyst, `engineer` to Engineer and `admin` to Admin.

1. Type the **Keycloak group**: its name (`analyst-l1`), its path (`team/analyst-l1`), or a realm role. The groups and roles recent sign-ins carried are offered as you type.
2. Choose the **Starting role**.
3. Choose **Clients** to put people on them with that role when their account is made, or none for a starting role only. The same group and role again adds its clients to the mapping.
4. Click **Add mapping**.

A mapping is used when someone's account is made, at their first sign-in through Keycloak; nothing changes for people who already have one. For example, someone in `analyst-l1`, mapped with no clients, signs in as an Analyst on no client; an admin can then add them to a client as an Engineer. Each sign-in also notes the starting role their groups give, which is ticked when an admin picks them in **Manage users**, and shown on their **SSO** badge. Deleting a mapping changes nobody's clients or roles.

### Signing in through TIDE's own form

Someone with a single sign-on account can also type their Keycloak password into TIDE's sign-in form (with a password-grant client, or **Direct access grants** on TIDE's client). TIDE asks Keycloak every time, so a password changed in Keycloak and an account disabled there count, and keeps the password's hash. Only when Keycloak can't be asked (it doesn't answer, or TIDE has no client allowed to check passwords) does that kept password sign them in. When Keycloak refuses a password TIDE kept, TIDE forgets it.

---

## Users, roles and sign-in

### Roles on each client

Each person can hold one or more roles on each client, and different roles on different clients. On a client, a person can do whatever any of their roles there allows.

| Role | Typically |
|------|-----------|
| **Admin** | Manages the client: its users, roles, destinations and settings, with full access to every page. |
| **Engineer** | Builds detection: changes rules, libraries, baselines and threats, and moves rules. |
| **Analyst** | Reads everything and tunes rules: records outcomes, raises GitLab issues and mutes findings. |
| **Sim Admin** | Runs the client's simulations. Granted and removed by super admins only. |
| **Support** | Opens **Diagnostics** for that client only. Granted and removed by super admins only. |

Engineer, Analyst and Sim Admin are described as a new client has them. What each can open and change is set per client in its **Role Templates**, on the **Users** tab of the client's page in Management (see [Choose what each role can do](CLIENTS.md#choose-what-each-role-can-do)). A client made before TIDE 7.1.5 keeps the access its roles had then.

### Platform Admin (super admin)

Super admins see every client and every setting, and set up the integrations every client uses. Grant or revoke it with **Platform Admin** in Management → Users, or in Diagnostics → Access. You can't change your own.

### Passwords

Someone who signs in with a TIDE account changes their own password in **Profile & Preferences**, under **Sign-in**: **Change email or password**.

If they've forgotten it, an admin opens **Management → Users**, the person's **⋮**, then **Reset password**, and gives them a temporary password. The person is signed out everywhere. When they next sign in, TIDE opens only their profile until they choose a new password. A client admin can reset passwords only for people whose every client they administer, and never for a Platform Admin. Single sign-on passwords belong to Keycloak: reset those there.

### Sessions

- A sign-in with a TIDE account lasts 24 hours.
- Signing out ends all of that person's TIDE sessions, in every browser. So does changing their password, an admin resetting it, or deactivating their account.
- Single sign-on sessions end through Keycloak when the person signs out.

### API keys

Each person creates their own API keys for the [External Query API](API.md) in **Settings → Profile & Preferences → API Key Management**. A key can read the clients its owner belongs to, and stops working while its owner is deactivated.

---

## Integrations

Integrations are added in TIDE. Super admins add them under **Settings → Management → Integrations** with **Add integration**, choosing what to add, and each has its own address, credentials and **Verify TLS certificate** setting. The list shows every integration, the Keycloak TIDE signs in with first; **Group by** → **Type** puts them in a group for each kind:

| Integration | Group | Used for |
|-------------|-------|----------|
| **SIEM** (Elastic, Wazuh) | SIEMs | Elastic: reading and writing detection rules. Wazuh: reading its rules and their alerts, never writing (see [Wazuh](#wazuh)). Splunk and Sentinel SIEMs can be recorded but don't sync yet. |
| **OpenCTI** | Threat intel | The threat actors (intrusion sets) Threat Landscape adds to ATT&CK's. |
| **GitLab** | Source control | The GitLab whose projects clients link, for rule backup and issues (see [Link GitLab projects](CLIENTS.md#link-gitlab-projects)). It has no token of its own: each project has its own. |
| **Keycloak** | Identity | Single sign-on: TIDE signs people in with it (see [Single sign-on with Keycloak](#single-sign-on-with-keycloak)). There is one. |

A client's admins then link the SIEM spaces and connectors their client should use from the client's page. Credentials are stored encrypted with the key in `data/credentials.key`; see [Backups](OPERATIONS.md#backups-and-upgrades).

### Wazuh

TIDE reads Wazuh 4.8 and later, and never writes to it. It signs in to two places, each as a read-only user of its own: the manager's API (port 55000) and the indexer (port 9200).

**The API user** needs a role with these four policies (Wazuh refuses a policy with the same actions and resources as one it already has, so use its own where they exist, whatever they're called):

| Actions | Resources |
|---------|-----------|
| `rules:read` | `rule:file:*` |
| `agent:read` | `agent:id:*` |
| `group:read` | `group:id:*` |
| `sca:read` | `agent:id:*` |

**The indexer user** needs a role with the cluster permission `cluster_composite_ops_ro`, and `read` on the index patterns `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`. Map the user to it.

**Test connection** signs in as each user, reads Wazuh's version (refusing one older than 4.8), tries each permission and each index, and says what's missing, for example *The API user can't read SCA results: allow it sca:read on agent:id:\**. It also lists the manager's agent groups, which clients link (see [Link destinations to a client](CLIENTS.md#link-destinations-to-a-client)).
