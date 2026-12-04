# Setting up clients

How an administrator connects TIDE to its SIEMs and threat feeds and sets up each client: its destinations, users and roles, rule validation and scoring. For signing in, single sign-on and what each role means, see [Configuration](CONFIGURATION.md); for syncing, backups and upgrades, [Operations](OPERATIONS.md).

Everything here is in **Settings → Management**. Integrations (SIEMs, OpenCTI connectors, GitLab, Keycloak) are set up by Platform Admins; a client's own settings by that client's Admins.

## The order to set things up

1. [Add your SIEMs](#add-a-siem) (Platform Admin).
2. [Create the client](#create-a-client).
3. [Link its destinations](#link-destinations-to-a-client): the SIEM spaces its rules live in.
4. [Assign its users and their roles](#assign-users-and-roles).
5. Sync its rules from **Rule Health** (see [Rules](RULES.md#sync-rules-from-your-siems)).
6. Optionally: [validation](#set-how-long-a-validation-lasts), [scoring](#choose-how-rules-are-scored), [threat feeds](#connect-threat-feeds), [GitLab projects](#link-gitlab-projects), classifications and Sigma assets.

## Add a SIEM

Who can: Platform Admins.

1. In **Management**, under **Integrations**, click **Add integration** and choose **SIEM**.
2. Give it a name and choose its type. For Elastic, enter its **Elasticsearch URL**, **Kibana URL** and **API key / token**. For Wazuh, enter its **Manager API URL**, **API user** and **API password**, then its **Indexer URL**, **Indexer user** and **Indexer password**: two read-only users (see [Wazuh](CONFIGURATION.md#wazuh)). (Splunk and Sentinel SIEMs can be recorded but don't sync yet.)
3. Tick **Verify TLS certificate** if TIDE should check its certificate (see [Certificates](CONFIGURATION.md#certificates)).
4. Click **Test connection**: it checks each Kibana space and how long each took to answer (for Wazuh, each permission TIDE needs and its agent groups). Then save.

For Elastic, create the API key as [The Elastic API key](#the-elastic-api-key) shows.

**OpenCTI** (for Threat Landscape's threat actors), **GitLab** and **Keycloak** (single sign-on, see [Configuration](CONFIGURATION.md#single-sign-on-with-keycloak)) are added the same way, with **Add integration**. A GitLab needs only its address: the tokens belong to the projects each client links (see [Link GitLab projects](#link-gitlab-projects)).

### The Elastic API key

Create TIDE's key in Kibana while signed in as an administrator (another API key can't create a key that has permissions). In Stack Management, open API keys, create a key, turn on "Control security privileges" and paste:

```json
{
  "tide": {
    "indices": [
      {
        "names": ["*"],
        "privileges": ["read", "view_index_metadata"]
      }
    ],
    "applications": [
      {
        "application": "kibana-.kibana",
        "privileges": [
          "feature_siemV2.all",
          "feature_securitySolutionCasesV3.read",
          "feature_discover.all"
        ],
        "resources": ["*"]
      }
    ]
  }
}
```

These are the permissions' names on Elastic 8.19.

- **Indices:** the key reads every index and writes to none. Kibana runs a rule with the key that last saved it, so a rule TIDE deploys, moves or changes fails on an index this key can't read. To narrow it, list your data indices with `.alerts-security.alerts-*` and `.preview.alerts-security.alerts-*`.
- **Spaces:** `"resources": ["*"]` covers every space. To narrow it, list each space TIDE uses as `space:<space id>`.
- **Kibana:**
  - `feature_siemV2.all` reads and writes detection rules and their exceptions and reads alerts.
  - `feature_securitySolutionCasesV3.read` reads cases, for [Outcomes from Kibana](#outcomes-from-kibana).
  - `feature_discover.all` is needed only to save a hunt to Kibana.
  - If you leave the **Elasticsearch URL** empty, add `feature_dev_tools.read`: TIDE then reaches Elasticsearch through Kibana.

**Test connection** says whether the key can read cases, without failing the test: a key without Cases read still syncs, and Rule Monitoring lists **Cases couldn't be read** on the destination. It says the same for exception lists: a sync that can't read one shows **Done, steps failed**, naming the lists.

Give the key no expiry date. When you replace it, don't invalidate the old key straight away: the rules TIDE last saved with it stop running once it stops working. First give them a new key in Kibana (Stack Management, Rules, select the rules, then Update API key).

## Create a client

1. In **Management**, under **Tenants & users**, open **Clients** and click **New client**.
2. Give it a name and create it. Click the client to open its page.

A client's page shows its figures at the top, then its set-up in four tabs, each holding sections, most with a **⋮** menu to manage them:

- **Integrations**: **Linked SIEMs**, **Linked CTI Connectors** and **GitLab Projects**.
- **Users**: **Assigned users**, with a column for each role, and **Role Templates**.
- **Systems & baselines**: **Systems** and **Baselines**.
- **Rule settings**: **Validation**, **Rule Monitoring**, **Outcomes from Kibana** and **Rule scoring**.

Click a section's heading to collapse or expand it; TIDE remembers that in your browser. The **⋮** at the top of the page has **Edit client** and, for a super admin, **Delete client**.

## Delete a client

Only a super admin can delete a client, and never TIDE's default client.

1. On the client's page, open the **⋮** at the top and choose **Delete client**.
2. The dialog says what goes with it, and lists its database files with their size. Type the client's name and choose **Delete client**.

Everything TIDE holds for the client is deleted, for good: its rules as TIDE has them, its systems, baselines and coverage, its history and Rule Monitoring, its reports, dashboards, settings and API keys, everyone's access to it, and its files in `data/` (its database, and the copies the maintenance window and Diagnostics fixes keep). Its rules in Kibana and its GitLab project are left as they are, and backups made before still hold it: to keep a copy, make a backup first in **Settings → Management → Backups**. TIDE won't delete a client while it is syncing or the maintenance window is running. The deletion is recorded in the audit log.

## Link destinations to a client

A **destination** is one space of one SIEM, linked to the client with a name and colour of your choosing (for example *DM3-Prod*). TIDE reads the client's rules from its destinations, and a system counts the rules at the destinations you choose for it.

1. On the client's page, under **Integrations**, click **Add SIEM** on **Linked SIEMs**.
2. Pick the **SIEM**, name the destination, and give the Kibana **space** ID (blank for Kibana's default space). The space ID is the space's real ID in Kibana, not the name. For a Wazuh SIEM, give one of its agent groups instead, picked from the ones the manager has (blank, or `*`, for every agent): the client sees only those agents. Two clients can share one Wazuh manager this way, each with its own group.
3. Optionally set a **Default index pattern**, which a rule created there starts with, and which **Use the default index** puts in place of a deployed or edited rule's own (Elastic only). Without one, a new rule starts with the index patterns the space searches by default in Kibana.
4. Click **Add SIEM**. Add as many spaces of as many SIEMs as the client uses.

**Edit**, in the **⋮** beside a destination, opens a dialog to change its **Name**, **Default index** and **Card colour** (the colour on its rules' cards and tags). **Match its colour in Kibana** gives it its space's colour in Kibana, read when you save and again at every sync; picking a colour makes it your own instead. It is ticked when you link a destination, and on the space a simulation links for itself. A space with no colour set in Kibana gets the one Kibana draws it in, worked out from the space's name as Kibana does. Renaming a destination never touches its rules, scores or validation. A Wazuh destination has **Include every Wazuh rule** in place of a default index: off, it holds the rules with an ATT&CK technique and your own; on, every rule Wazuh has (thousands more), from the next sync.

**Remove**, in the same **⋮**, takes that one destination off the client: its rules leave this client's TIDE, and nothing changes in Kibana or Wazuh. The SIEM's other spaces linked to the client stay, and adding the destination again brings its rules back at the next sync.

## Assign users and roles

1. On the client's page, under **Users**, click **Add users** on **Assigned users**.
2. Tick everyone to add. The box above the list searches it by username, name or email.
3. Tick their **Roles on this client**, then **Add users**. Everyone ticked gets those roles; someone already on the client keeps the roles they have.

An admin of the client who isn't a super admin types the usernames instead, one to a line or with commas between, as TIDE doesn't list other clients' people to them.

**Assigned users** lists each user's roles on the client. To change them, open the user's **⋮**, choose **Edit roles**, tick the roles they should have and **Save**. **Remove**, in the same **⋮**, takes them off the client: their account, and their roles on other clients, stay as they are.

To see or change every client someone is on, open **Settings → Management → Tenants & users → Users**, the person's **⋮**, then **Clients**: tick their clients and **Save**.

A user can hold several roles on a client, and different roles on different clients. What each role can open and change is set in the client's **Role Templates** (see [Choose what each role can do](#choose-what-each-role-can-do)).

Someone who signs in with Keycloak gets their start from its **Role mapping** (see [Give roles from Keycloak groups](CONFIGURATION.md#give-roles-from-keycloak-groups)); after that they are added and their roles set here, as anyone else's. In **Add users**, their starting role is shown beside their name (*Keycloak: Analyst*), and their **SSO** badge in **Source** shows it on hover.

### Create users, and add several at once

**Settings → Management → Tenants & users → Users** lists every account. **Add user** makes a TIDE account: give it a **Username** and a **Password** (and an **Email** and **Full name** if you like), then add the person to a client. When they sign in, TIDE opens a client they hold a role on. People who sign in with Keycloak get their account at their first sign-in.

Each row has a tick, and the tick in the table's heading takes every row. Ticking anyone brings up a bar with **Clear**, which unticks them, and **Add to client…**: choose the **Client** and the **Roles on this client**, then **Add to client**. Everyone ticked is added with those roles; someone already on that client keeps the roles they have.

An admin of some clients sees their own clients and people here, and adds only to those.

## Choose what each role can do

On the client's page, under **Users**, **Role Templates** has a row for each group of pages and a column for each role. A user can do whatever any of their roles on that client allows.

| Group | Pages | **Read & write** also lets them |
|-------|-------|--------------------------------|
| Overview | Home, Dashboard | edit the client's dashboards |
| Systems & coverage | Systems, Baselines, Detection Backlog, CVE Overview | change systems and baselines, and map rules to their techniques |
| Detection rules | Rule Health, Rule Monitoring, the rule window | change rules in TIDE and the SIEM; move, duplicate and merge them |
| Rule Tuning | Rule Tuning | record outcomes, mark rules tuned, raise GitLab issues and mute Rule Monitoring's findings |
| Libraries & hunting | Sigma Rules, Elastic Rules, Hunting | deploy rules and save hunts |
| Threats & MITRE | Threat Landscape, Heatmap, MITRE ATT&CK | sync threat actors |
| Simulations | Simulations | start, run and end them |
| Documentation | Documentation, Changelog | (nothing to change) |

1. For Engineer, Analyst and Sim Admin, choose **None**, **Read** or **Read & write** in each group's row. Each choice is saved at once, and applies from that user's next page.
2. Admin always has **Full access**, and Support opens Diagnostics for the client and nothing else. These two are set by TIDE, as are the rows under **Set by TIDE**: Management and the client's page are an Admin's, Diagnostics is Support's (and every super admin's).
3. To start again, open the **⋮** on **Role Templates** and choose **Reset to defaults**.

A new client starts with the defaults. A super admin sets them in **Settings → Management → Tenants & users → Role defaults**, in the same grid; changing them changes no existing client. Out of the box, Engineers read and change rules, libraries, baselines and threats, Analysts read everything and tune rules, and Sim Admins read everything and run simulations.

## Set how long a validation lasts

Under **Rule settings**, in **Validation**, **Validation mode** decides when a rule's validation turns *due soon* and then *expired* (see [Validate a rule](RULES.md#validate-a-rule)):

- **Master cadence**: one schedule for every rule. Set the weeks until it turns amber and until it expires.
- **By criticality**: a schedule per severity, so critical rules are rechecked sooner.

Click **Save thresholds**.

The **Rule Monitoring** section below holds [Rule Monitoring](RULES.md#rule-monitoring)'s thresholds for this client; leave one blank for TIDE's default, and click **Save**:

- **Expect new data every (hours)**: how long an index pattern may go without a new event before it is listed under **No recent events in the index pattern** (default 24). An index pattern can have its own, set from Rule Monitoring with **Expect new data every…** for a source that sends now and then or is retired. Those are listed below, each with **Use the client's** to go back to the client's window.
- **Noisy over (alerts a day)** and **Or over (% of its space)**: a rule is listed under **Too many alerts** when it averages more alerts a day than the first over the last 7 days (default 100), or makes more than the second share of its space's alerts while the space has that many a day (default 50%).
- **Silent after (days without alerts)** and **Once enabled for (days)**: an enabled rule is listed under **No alerts for a long time** when it has raised no alert in the first (default 90, and at most 90, as far back as TIDE counts alerts) and has been enabled at least the second (default 30). A Wazuh rule is listed only when it is your own: Wazuh's stock ruleset is never listed, as most of it never fires.
- **Upstream update pending after (days)**: a rule whose Elastic or Sigma original was updated longer ago than this, and not reviewed, is listed under **Upstream update not reviewed** (default 30).
- **Many exceptions over (items)**: a rule with more exception items than this, across its own list and the shared lists it uses, is listed under **Many exceptions** (default 10).
- **List expired or changed validations**: lists, as Info, each enabled rule never validated, whose validation has expired under the validation policy above, or that was edited since it was last validated. Off by default.
- **List rules whose alerts are left open**: lists a rule under **Alerts left open** when at least 50 of the alerts it raised 8 to 30 days ago, and 80% or more, are still open in Kibana. On by default. A case closes its alerts only when the analyst chooses that as they close it; alerts left open in a case that was closed aren't counted, once TIDE can read the space's cases.
- **Outcomes over (days)** and **Judged alerts needed**: what rules' alerts turned out to be is counted over the first (default 30), and a share is shown, and found too high, only from the second (default 10). *Judged* alerts are true positives, benign true positives, false positives and duplicates.
- **False positives share (%)**, **Bad data share (%)**, **Expected activity share (%)** and **Duplicates share (%)**: a rule is listed under **Mostly false positives**, **False positives from bad data**, **Mostly expected activity** or **Mostly duplicates** when at least this share of its judged alerts had that outcome (defaults 50, 25, 80 and 50).
- **Stop saves Elastic's validator refuses**: **Create rule**, **Save** and **Deploy** don't write a rule to Kibana when Elastic's own validator can't parse its query, or finds a value that doesn't fit its field's type (see [Checked with Elastic's validator](RULES.md#checked-with-elastics-validator)). Off by default: the form names the problem and the rule is written.

## Outcomes from Kibana

At each sync TIDE reads what the client's closed alerts turned out to be, as Kibana holds it, for [Rule Tuning](RULES.md#rule-tuning). It never changes an alert, a case or a Kibana setting. Each closed alert gets one outcome: its alert tag when it has one that names an outcome, otherwise the outcome its case was closed with. A case's outcome counts only for a case whose alerts all come from one rule, since it can't say which of several rules' alerts it meant.

Under **Rule settings**, **Outcomes from Kibana** sets how Kibana's values map onto TIDE's outcomes, one set for all the client's destinations:

- **Case outcome**: where your case tool leaves the outcome as it closes a case: **Case tags**, **Case category**, or one of the space's case custom fields. **Off** (the default) takes no outcome from cases.
- **Alert tags** and **Case values** list each value found in the last 90 days, with how many closed alerts or cases hold it, and the outcome it maps to. A value named as an outcome maps to it from the start, however it is written: *TP*, *True Positive*, *FP*, *False Positive*, *BTP*, *Benign True Positive*, *Duplicate*. Choose another outcome, or **Ignore**, for any value. Kibana's own *Further investigation required* tag is ignored.
- **Closing reasons** shows once a SIEM on Elastic 9.6 or later gives alerts one: a closing reason wins over the alert's tags.

Click **Save**: the mappings apply from the next sync. For analysts to tag an alert's outcome themselves, add *True Positive* and *Benign True Positive* to Kibana's alert tags in each space (in Kibana: Stack Management → Advanced settings → Security Solution → Alert tags), beside its *False Positive* and *Duplicate*. Keep one outcome tag per alert: an alert with two counts under the first.

What people record in TIDE with **Record outcome…** counts only for a rule with no outcome from Kibana in the window, and always shows in its mark.

## Choose how rules are scored

**Rule scoring**, under **Rule settings**, sets how many points each check is worth for this client. A rule's score is the percentage it earns of the points that apply to it, so the points needn't add up to 100. Set a check to 0 to switch it off. The section shows **Default weights** or **Custom weights**, and the total allocated.

## Connect threat feeds

- **Linked CTI Connectors**, under **Integrations** on the client's page: click **Add connector**, pick an OpenCTI connector set up under **Integrations**, then **Add connector**. **Sync threats** (Threat Landscape's **⋮** menu) then brings in its intrusion sets. **Remove**, in a connector's **⋮**, takes it off the client: the next **Sync threats** no longer reads it, and the connector itself stays under **Integrations**.

## Link GitLab projects

Who can: the client's Admins, once a Platform Admin has added the GitLab under **Integrations**.

A client links the GitLab projects TIDE should use: one to back up its rules to, and any number to raise issues in, for example one for engineers and one for analysts. One project can do both. Each project has its own access token, so TIDE reaches only the projects you link. Issues are raised from Rule Monitoring's **Raise issue** (see [Rule Monitoring](RULES.md)); rules are backed up as below.

1. In the project, make a project access token (**Settings → Access tokens**) with the `api` scope. Give it the **Developer** role for rule backup (**Maintainer** if the branch is protected), or **Planner** or above for issues only. Keep the project private: a backup holds every rule's logic.
2. On the client's page, under **Integrations**, click **Add project** on **GitLab Projects**. Choose the GitLab, tick what it's for under **Use it for** (**Rule backup**, **Issues** or both), then enter its path (as in its address, `group/project`), an optional name, and the token. For rule backup, also the branch (`main` unless you choose another), optionally a folder in it, and under **Back up** the destinations to back up (all of them unless you untick some).
3. Click **Add and test**. TIDE tests the project the way it will use it and says whether it's ready, or what to fix: a token GitLab doesn't accept, a project the token can't see, a role too low, a protected branch it can't push to, issues turned off, a project that isn't private, or a token that expires within 14 days.

Each project's **⋮** has **Test**, which tests it again, **Edit**, which changes what it's for, its name and its token and, for rule backup, its branch, folder and destinations, and **Remove**, which stops TIDE using it and changes nothing in GitLab. TIDE never shows a token again; leave the token blank to keep it. **Settings → Diagnostics** lists projects that failed their last test or whose token is about to expire.

When a project needs attention, a <tide-icon name="triangle-alert" size="14"></tide-icon> sits beside its **⋮**: amber when it can still be used, red when it can't or its last backup failed. Click it to read why, in full: what its last test found, why its last backup failed, or what that backup left as it was.

### Rule backup

Kibana holds the rules; the backup project holds their copy. After each sync, TIDE backs up the destinations that sync covered: every rule, Elastic's prebuilt rules too, and the exception lists they use. **Back up now**, in the backup project's **⋮**, backs up all its destinations at once, as the last sync read them (use it for the first backup). The project shows its last backup, how it went and a link to the commit.

- *Which destinations:* every destination of the client, including ones linked later, unless you untick it under **Back up** (the project's **Edit**). A destination you untick keeps its folder as it was then, and the README says it isn't backed up; delete the folder in GitLab if you don't want it. Tick it again and the next backup brings it up to date.
- *Pausing:* **Pause backups**, in the same **⋮**, stops every backup to the project, after syncs and **Back up now**, and keeps the project linked with its settings. **Resume backups** starts them again; the next backup catches up on everything that changed meanwhile.
- *Where:* in the project's folder (or at its top), each destination has a folder named after it, with `rules/<rule id>.json` and `exceptions/<list id>.json`. A `README.md` in the folder (`RULES.md` at the top of the project) lists every rule by name with a link to its file. A destination you rename moves its folder; a rule you rename keeps its file; a rule given its own rule id moves to its new file. Git keeps each file's history through a move.
- *What:* each rule as Kibana holds it, with its keys in order and without what changes when the rule hasn't (when it was last updated, its revision, its last run), so a file changes only when the rule does. Each commit lists what changed and who last changed it in Kibana, and carries `[skip ci]`, so the project's pipelines don't run on a backup.
- *Changes made in GitLab:* Kibana wins. A rule file changed in GitLab is put back to Kibana's version at the next backup, and a file added to a destination's `rules` or `exceptions` folder that isn't one of its rules or lists is removed. The commit says what it put back, Rule Monitoring lists the rule under **Backup changed in GitLab** for 7 days, and the project's history keeps the change. Make changes to rules in Kibana or TIDE instead. Anything else in the project, including other files in the destination's folder, is never touched.
- *When it leaves things as they are:* a destination TIDE holds no rules for yet (sync it first), and an exception list Kibana didn't give at that time, keep what the backup has, and the project's <tide-icon name="triangle-alert" size="14"></tide-icon> says so, naming the rules that use the list. If GitLab doesn't answer, the backup fails and changes nothing: the sync still finishes, and Rule Monitoring shows the failed step.

## Move systems and baselines between clients

On the client's page, under **Systems & baselines**:

- **Systems** lists the client's systems. **Add system** brings one here from another client: pick the client under **Move from client**, then the system, then **Move here**. To send one away, open its **⋮** and choose **Move to another client…**; **Open**, in the same **⋮**, opens its page. A system takes its baselines, devices and history with it. You need Admin on both clients.
- **Baselines** lists the client's baseline templates; a template's name, or **Open** in its **⋮**, opens it. **Add baseline** copies one from another client: pick the client under **Clone from client**, then the baseline, then **Clone baseline**. The other client keeps its own, and the copy keeps the name (with *(clone)* added only when this client already has a template of that name). **Delete template**, in a template's **⋮**, deletes it and its techniques from this client; systems it was applied to keep their own copy.

New systems and templates are made on the **Systems** and **Baselines** pages of the client they belong to, and a system is deleted on its own page.

## Shared settings

- **Classifications**: the classification names and colours systems can carry.
- **Sigma assets**: **Custom pipelines** and **Postprocessing templates** for converting Sigma rules; **Assign tenants** chooses which clients may use each.
- **Data export & import** and **Backups** are covered in [Operations](OPERATIONS.md). **Query** is in [Diagnostics](OPERATIONS.md#diagnostics).
