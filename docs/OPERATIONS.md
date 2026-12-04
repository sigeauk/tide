# Operations

How TIDE runs day to day, and how to look after it: syncing, OpenCTI, how coverage is worked out, backups and upgrades, moving to new hardware, disk space, and what to do when something goes wrong.

[← Back to the README](../README.md)

**Contents:** [How TIDE runs](#how-tide-runs) · [What runs on its own](#what-runs-on-its-own) · [Syncing rules](#syncing-rules) · [OpenCTI connectors](#opencti-connectors) · [Rule-log export](#rule-log-export) · [How coverage is worked out](#how-coverage-is-worked-out) · [Backups and upgrades](#backups-and-upgrades) · [Moving to new hardware](#moving-to-new-hardware) · [Reclaiming disk space](#reclaiming-disk-space) · [Diagnostics](#diagnostics) · [Troubleshooting](#troubleshooting)

---

## How TIDE runs

TIDE is two containers, started by `docker-compose.yml`:

| Container | What it does |
|-----------|--------------|
| `tide-nginx` | Serves TIDE over HTTPS on port 443 with your certificate. |
| `tide-app` | The application. It keeps all its data in the `data/` folder on the host. |

### Where your data lives

Everything TIDE keeps is in `data/`, next to `docker-compose.yml`:

| In `data/` | What it holds |
|------------|---------------|
| `tide.duckdb` | Users, roles, clients, and SIEM and integration settings. |
| `credentials.key` | The key that encrypts the SIEM, connector, GitLab and Keycloak credentials TIDE stores. Created on the first start. **Without it, those credentials must be entered again.** |
| `<client>_<id>.duckdb` | One database per client: its rules, scores, validations, systems and baselines. Deleted with the client. |
| `sigma_pipelines/`, `sigma_templates/` | Your Sigma conversion pipelines and templates. |
| `log/` | TIDE's log, and the rule-log exports. |
| `diagnostics-backups/` | A copy of a client's database taken before each Diagnostics fix (the last three). |

ATT&CK, NIST 800-53, the SigmaHQ rules and Elastic's detection rules and hunting queries are built into the image, not kept in `data/`. They update when you upgrade TIDE.

---

## What runs on its own

| What | When | Where |
|------|------|-------|
| Rule sync from your SIEMs | When someone clicks **Sync** (the rules) or **Run checks** (the rules and their checks), or in the maintenance window if it is turned on | Rule Health, Rule Monitoring, Rule Tuning; Management → Maintenance window |
| Threat Landscape actors | Only when someone chooses **Sync threats** | Threat Landscape |
| Rule-log export | Daily, at each SIEM's scheduled time, if turned on | Management → Integrations, a SIEM's card → Rule Logging |
| Backups | Daily, at the scheduled time, if turned on; or in the maintenance window | Management → Backups |
| Maintenance window (sync, back up, reclaim disk space) | On the days and at the time chosen, if turned on | Management → Maintenance window |
| CVE data (CISA KEV) | Only when someone imports a file | CVE Overview → Actions → Import CVE |
| Coverage and heatmaps | Worked out each time a page opens | — |

Nothing else runs in the background. Outside the maintenance window, a rule sync is always started by a person, for one client at a time.

### The maintenance window

Out of hours, the maintenance window keeps Rule Monitoring current, backs up, and reclaims the disk space database files never give back on their own. It is off until a super admin turns it on in **Settings → Management → Maintenance window**: tick **Run the maintenance window**, choose the days and the start time (server time) and the steps, and **Save**. **Run now** runs it straight away. The steps run in this order, one client at a time:

1. **Sync every client**: each client's destinations, as **Run checks** does: the rules, then their data, alerts and exceptions, which on a busy SIEM is what takes the time. A client already syncing is skipped. Each sync is listed in **Diagnostics → Sync activity**, by *maintenance window*.
2. **Back up**: the backup **Backups** makes. While the window runs it, it replaces the daily backup schedule; how many to keep is still set under **Backups**.
3. **Reclaim space**: a database file of at least 200 MB that compacting would make 30% or more smaller is compacted. Compacting needs the files closed, so TIDE restarts: every signed-in page says when, 15 minutes ahead, with **Delay 30 minutes** (up to 2 hours in all, then **Postpone to the next window**). At the restart, TIDE compacts each file as it starts, before opening any, the same way as [by hand](#reclaiming-disk-space): checked table by table, and left untouched if a check fails. The original is kept beside it as `<file>.duckdb.pre-compact-<time>`, until the file is next compacted. TIDE is back within a few minutes. The panel's **Restart now** and **Postpone to the next window** do the same for a super admin.

The panel shows the last run step by step, with each file's size before and after.

Docker must restart TIDE when it stops, as `restart: unless-stopped` in the shipped `docker-compose.yml` does; if you changed that, don't use **Reclaim space**.

---

## Syncing rules

In **Rule Health**, the **⋮** menu holds the sync options for the client you have selected:

- **Sync** reads the rules from every destination (a SIEM and one of its spaces) linked to the client. Hover over it to sync one destination only.
- **Sync with mappings** does the same, and also asks each SIEM again which fields its indexes have. Use it after changing index mappings. A normal sync only rechecks index patterns not checked in the last 24 hours.

These read the rules only, so a rule made in Kibana is in TIDE in seconds. The checks behind Rule Monitoring and Rule Tuning (whether each rule's data is arriving, its alerts and their outcomes, the exception lists, GitLab's issues and Elastic's validator) are **Run checks**, in those pages' **⋮** menu, which reads the rules again and then checks them. On a busy SIEM it takes minutes, so the [maintenance window](#the-maintenance-window) runs it overnight; Rule Monitoring's **Last synced** card says beneath when the checks last ran.

You can leave the page while a sync runs. The **Last synced** card shows when the client's rules were last synced. A sync that didn't finish cleanly is shown under the page title:

| Result | What it means |
|--------|---------------|
| **Done** | Every destination answered and its rules were read. |
| **Done, steps failed** | The rules were read, but a step TIDE runs afterwards failed, such as cleaning up score history; the result names it, and Rule Monitoring lists it until a sync's steps succeed (a check's, until the checks run again). |
| **Partly done** | Some destinations didn't answer; the result names them. Their rules keep their last state and show **SIEM offline**. |
| **Failed** | The sync stopped with an error, shown with the reason. |
| **Interrupted** | TIDE restarted while the sync ran. |

For anything but **Done**, **Retry** runs the same sync again over the same destinations, with the checks if it ran them. Rule Monitoring and Rule Tuning show the last run of the checks. Every sync is also listed in **Diagnostics → Sync activity** for 90 days.

When the client has a GitLab backup project whose backups aren't paused, a sync ends by backing up the rules of the destinations it read that the project backs up (see [Rule backup](CLIENTS.md#rule-backup)). A backup that fails, for example because GitLab didn't answer, shows as **Done, steps failed**, and changes nothing in the project.

A rule deleted in Kibana is marked **Deprecated** at the next sync, keeping its history, links and mappings. TIDE does this only when Kibana returned every rule it says the space holds, so a sync cut short never deprecates a rule that still exists. Two Diagnostics checks show when that keeps happening:

- **Destinations whose last two syncs could not read every rule**: TIDE still counts rules there that may have been deleted in Kibana. To clear one you know was deleted, open it and use **Sync this rule**.
- **Rules sharing a rule id in Kibana**: Kibana holds two rules under one rule id, usually a copy and Elastic's own prebuilt rule. TIDE holds one of them; delete the one you don't need in Kibana.

Syncs run when someone starts one. TIDE's figures for a destination are as of its last sync, so **Destinations not synced for 7 days** lists those that have fallen behind, with when each was last synced. Rule Health's **Last synced** card counts them in red, and reports say when the rules were last synced.

---

## OpenCTI connectors

A connector links TIDE to an OpenCTI. A super admin adds it once in **Management → Integrations** (**Add integration** → **OpenCTI**), with OpenCTI's address and an API token; each client that should use it links it from the client's page (**Linked CTI Connectors → Add connector**). **Sync threats** in **Threat Landscape**'s **⋮** menu then adds the intrusion sets of the client's OpenCTI to ATT&CK's actors, for that client only, and shows how much of each one's techniques your rules cover. Each sync replaces the client's OpenCTI actors with what OpenCTI holds then; if an OpenCTI doesn't answer, the client keeps the actors it had until a sync reaches it. **Create baseline**, in an actor's window, turns its techniques into a baseline.

- **Connection status.** A connector shows **Active** when its last connection test passed, **Failed** when it didn't (hover for the reason), or **Untested**. **Test connection**, in its card's **⋮**, asks OpenCTI for its version, as a sync would connect.

---

## Rule-log export

Each SIEM can write a daily file of its rules' scores for your log platform to collect. Turn it on in **Management → Integrations**, on the SIEM's card, under **Rule Logging**: choose the spaces, the time (server time) and how many days of files to keep.

Files are written to `data/log/rules/<SIEM>/<date>-<space>-rules.log`, one JSON line per rule, and copied to the folder `RULE_LOG_PATH` names if it is set (see [Configuration](CONFIGURATION.md#optional)).

---

## How coverage is worked out

**Which rules count for a system.** A rule lives in one destination: a SIEM and one of its spaces. Each system chooses which of its client's destinations count toward its coverage (its **SIEM coverage**), usually the production ones. A rule mapped to a baseline technique covers it on that system only if the rule, or a linked copy of it, is enabled in a counted destination; otherwise the mapping is kept but shows **Not counted**. One Rule Monitoring finds can't work now still counts, but is left out of the system's **Effective** coverage. A system with no SIEM coverage chosen isn't scored.

**Each system has its own copy of a baseline.** Applying a baseline template to a system copies it. Changing one system's copy, including mapping or relinking a rule, never changes the template or another system's copy.

| Figure | When it's worked out |
|--------|----------------------|
| Rule scores | At each rule sync, and when a client changes its scoring points. Each rule's score history is kept. |
| Baseline and system coverage | Each time a page opens, from the mapped rules and each system's SIEM coverage. |
| ATT&CK coverage (heatmap, MITRE pages) | Each time a page opens: a technique is covered when an enabled rule carries it. |

---

## Backups and upgrades

### Scheduled backups

Turn them on in **Settings → Management → Backups** (super admins): tick **Back up every day at**, choose the time (server time) and how many backups to keep, and **Save**. **Back up now** makes one straight away. While the [maintenance window](#the-maintenance-window) has its **Back up** step, it makes the backup instead, after syncing.

- Each backup is a folder named for when it was made and the TIDE version that made it, `tide-backup-<date>-<time>-v<version>` (for example `tide-backup-20261020-181056-v6.2.3`), in the folder `BACKUP_PATH` names (default `backups/` next to `docker-compose.yml`). Put it on another disk if you can (see [Configuration](CONFIGURATION.md#optional)). Backups made before 6.2.3 have no version in their name; the Backups panel's **TIDE** column shows it.
- It holds a copy of every database, `credentials.key` and your Sigma pipelines and templates. TIDE keeps running while it's made.
- Copies hold only live data, so a backup is usually far smaller than `data/` (database files never shrink on their own).
- Older backups beyond the number you keep are removed. A backup refuses to start when the disk lacks room, and the Backups panel shows the last result and why it failed.
- A backup contains every client's data and the key to the stored credentials: protect the folder as you would `data/`.

Keep a copy of `.env` and `certs/` somewhere safe as well; they aren't in the backup.

### Back up by hand

Without the scheduled backups, copy `data/` yourself, on the host in TIDE's folder. As with a restore, each command is one way to carry out its step. If a command says `Permission denied`, run it with `sudo`.

1. **Stop TIDE.** Then nothing writes to its databases while they're copied, so the copy is whole.

    `docker compose stop tide-app`

2. **Copy `data/`** into a folder named with today's date and the TIDE version, such as `/backup/tide-data-2026-10-20-v6.2.3`. Put it on another disk if you can.

    `cp -a data/ "/backup/tide-data-$(date +%F)-v$(sed -n 's/^TIDE_VERSION=//p' .env)/"`

    `cp -a` copies the folder and everything in it, keeping the files' dates and permissions. The name is built as the command runs: `$(date +%F)` is today's date, such as `2026-10-20`, and `$(sed -n 's/^TIDE_VERSION=//p' .env)` is the version in `.env`: `sed` finds the line that starts with `TIDE_VERSION=` and prints what follows it (`-n` prints nothing else). Unlike the restore's `sed -i`, this only reads `.env`. `/backup/` is an example: use the folder you keep backups in. If `.env` says `latest`, or your deployment keeps the version somewhere else, type the version number into the name instead, so you know which version made the copy.

3. **Start TIDE** again.

    `docker compose up -d tide-app`

**`data/credentials.key` must always be backed up with the databases**, or the stored SIEM and connector credentials can't be read after a restore. A copy of `data/` includes it.

### Restore a backup

A backup holds TIDE's data. The TIDE version that runs it is set separately, by `TIDE_VERSION` in `.env`, so when you restore you also choose the version:

- **The version that made the backup** (the version at the end of its name) puts TIDE back exactly as it was. Use it to go back after an upgrade that went wrong.
- **A newer version** upgrades the restored databases as it starts. For example: you run 6.5.1 and back up, then upgrade to 6.5.2, which breaks something. When 6.5.3 is out, upgrade to it and restore the 6.5.1 backup into it; the version doesn't change during the restore.
- **Never an older version** than the one that made the backup: an older TIDE can't read a newer TIDE's databases.

In **Settings → Management → Backups**, **Restore steps** on a backup's row shows these steps with that backup's name and version filled in. Run them on the host, in TIDE's folder. Each command is one way to carry out its step: do each step however suits how you run TIDE. If a command says `Permission denied`, run it with `sudo` (TIDE writes the files in `data/` as root).

1. **Stop TIDE.** Then nothing writes to its databases while they're replaced. The container is kept, only stopped, and nginx keeps running.

    `docker compose stop tide-app`

2. **Set the TIDE version, only to change it.** Skip this step to restore into the version TIDE runs now. To go back to the version that made the backup, set `TIDE_VERSION` in `.env` to that version: edit the file (for example `nano .env`), or run

    `sed -i 's/^TIDE_VERSION=.*/TIDE_VERSION=<version>/' .env`

    which rewrites the line that starts with `TIDE_VERSION=` (`-i` changes the file itself; `s/old/new/` replaces the matched line). `grep ^TIDE_VERSION .env` shows the version set. If `.env` is written by your deployment, for example an Ansible playbook, set the version there instead: a change made on the host is overwritten at the next deployment. That version's image must be on the host, or Docker must be able to pull it; without internet access, `docker load` it first, as in the [Quick start](../README.md#2-get-the-images). Put back that version's `docker-compose.yml` and `nginx/` folder too (the copies you kept when upgrading), and after step 5 run `docker compose restart tide-nginx`.

3. **Set your current data aside.** Every database and `credentials.key` move to a new folder named for this moment, such as `data-before-restore-20261020-183000`. Nothing is deleted, and the rest of `data/`, such as logs and the backup schedule, stays as it is.

    `old=data-before-restore-$(date +%Y%m%d-%H%M%S) && mkdir "$old" && mv data/*.duckdb* data/credentials.key "$old"/`

    `old=…` names the folder, `mkdir` creates it, and `mv` moves the files (each `.duckdb` file and its `.wal`). `&&` runs each part only if the one before it worked.

4. **Copy the backup in.** Everything in the backup's folder is copied into `data/`, keeping the files' dates and permissions (`-a`), then the copied `manifest.json`, which only describes the backup, is deleted. The Sigma pipelines and templates are replaced by the backup's copies; any added since stay. The backup itself isn't changed, so you can restore it again. If `BACKUP_PATH` is set, copy from that folder instead of `backups/`; for a copy made by hand, copy from it (it has no `manifest.json` to delete).

    `cp -a backups/<backup>/. data/ && rm data/manifest.json`

5. **Start TIDE.** TIDE's container is created from `docker-compose.yml` and `.env`, so it runs the version `.env` names, on the restored data; a newer version than the backup's upgrades the databases as it starts. `-d` leaves it running in the background. If your deployment starts TIDE, run it instead.

    `docker compose up -d tide-app`

6. **Check it.** Watch TIDE start (Ctrl+C stops showing the log, not TIDE). When the log says `Application startup complete`, sign in, check your clients are there, and sync each client's rules: what was changed in TIDE after the backup was made is lost, but what TIDE changed in Kibana since is still there. Remove the `data-before-restore-…` folder once TIDE runs normally.

    `docker compose logs -f tide-app`

### Upgrade

Read the release's notes in the [Changelog](../CHANGELOG.md) first: some releases ask you to do something before or after upgrading.

1. **Back up.** **Back up now** in Management → Backups, or by hand as above. Keep that backup until the new version runs well. If it doesn't, restore the backup into the version that made it, or into a later release once there is one (see [Restore a backup](#restore-a-backup)).

2. **Get the release's files.** Copy the new release's `docker-compose.yml` and `nginx/` folder over yours, as you did when installing (see the [Quick start](../README.md#1-get-the-files)); keep your `.env`, `certs/` and `data/`. If you changed either file, make the same change in the new copy. Keep your old copies until the new version runs well: going back needs them too.

3. **Set the new version.** Set `TIDE_VERSION` in `.env` to the new release: edit the file (for example `nano .env`), or run the command below, which rewrites the line that starts with `TIDE_VERSION=`. If `.env` is written by your deployment, for example an Ansible playbook, set the version there instead: a change made on the host is overwritten at the next deployment.

    `sed -i 's/^TIDE_VERSION=.*/TIDE_VERSION=<version>/' .env`

4. **Get its image.** With internet access, `docker compose pull` downloads it; without, `docker load` it as in the [Quick start](../README.md#2-get-the-images).

    `docker compose pull`

5. **Start it, then restart nginx.** TIDE's container is created again with the new version, and TIDE upgrades its databases as it starts. nginx reads its configuration only as it starts, and `up -d` leaves it running when its own settings haven't changed, so restart it to load the release's `nginx.conf`. If your deployment starts TIDE, run it instead.

    `docker compose up -d && docker compose restart tide-nginx`

6. **Watch it upgrade.** When the release changes the databases, the log says `Migrations complete` once they're upgraded; `Application startup complete` says TIDE is ready (Ctrl+C stops showing the log, not TIDE).

    `docker compose logs -f tide-app`

7. **Review rule updates.** Each release brings Elastic's rules and the Sigma rules as they were when it was built. In **Rule Health**, set the **Upstream** filter to **Elastic update available** and **Sigma update available** to see your rules whose Elastic or Sigma original has changed since, and open each one: **Upstream → Review update** shows the changes section by section, so you take only what you want. Kibana updates Elastic's prebuilt rules itself (Rules → Rule updates).

---

## Moving to new hardware

### Copy everything

The simplest move. Both hosts must run the same TIDE version.

1. Stop TIDE on both hosts: `docker compose stop`.
2. Copy the whole `data/` folder (including `credentials.key`), `.env` and `certs/` to the new host.
3. Start TIDE on the new host: `docker compose up -d`.

This moves every client, user and integration setting exactly as it was.

### Export and import

Use this to move some clients rather than all, or to move to a host running a newer TIDE (a file from a newer TIDE can't be imported into an older one). It's in **Settings → Management → Data export & import** (super admins).

1. Install TIDE on the new host with its own `.env` and `certs/`, and sign in as a super admin.
2. On the old host, export each client. Tick **Include users, tenant roles and permissions** on one of them. Each export is a JSON file of rules with their history and validation, baselines with their rule mappings, and systems. No passwords, API keys or Keycloak IDs are included.
3. On the new host, add the SIEMs and Keycloak again (their connection details are not exported), then import each file. Choose **+ Create a new client** for a new client, and tick **Also import users** where the file has them.
4. Link each client's destinations again (the same SIEM and space as before), then sync each client's rules.

Importing adds and never deletes: existing rows are kept, and a baseline whose name already exists isn't duplicated. A client the import creates takes the file's Role Templates; importing into an existing client keeps its own. Imported TIDE accounts have no password until an admin sets one with **Reset password** (see [Passwords](CONFIGURATION.md#passwords)). Single sign-on users sign in as before once they exist in the new Keycloak realm with the same username or email.

---

## Reclaiming disk space

A database file never shrinks on its own, and can come to hold far more space than its data. That space slows every sync, so TIDE compacts, as it starts, any file of 200 MB or more that compacting would make half or more smaller: checked table by table, and left untouched if a check fails. Some of a file's space is its tables' indexes, which compacting doesn't give back, so when TIDE can't tell from the file alone, it copies the file to see. The copy takes about as long as the file's data takes to copy, and TIDE doesn't copy the file again until it has grown by half. The original is kept beside it as `<file>.duckdb.pre-compact-<time>` until the file is next compacted; delete it once TIDE runs normally. TIDE's log says what was compacted. The [maintenance window](#the-maintenance-window) also reclaims space out of hours, from files that compacting would make 30% or more smaller. To do it by hand, first see how much each file could shrink:

```bash
docker exec tide-app python -m app.scripts.diag_sync --state
```

Its **Files** section lists each file's empty space and the command to reclaim it. Compacting needs TIDE stopped, because only one process may open a database at a time:

```bash
docker compose stop tide-app

# Dry run: makes the compacted copy, reports its size and how much would be reclaimed, then removes it; changes nothing
docker compose run --rm --no-deps tide-app python -m app.scripts.compact_duckdb /app/data/<file>.duckdb

# Compact it
docker compose run --rm --no-deps tide-app python -m app.scripts.compact_duckdb /app/data/<file>.duckdb --apply

docker compose up -d
```

The file is rewritten and checked table by table before it replaces the original; if any check fails, the original is left untouched. The original is kept beside it as `<file>.duckdb.pre-compact-<timestamp>`: delete it once TIDE runs normally.

---

## Diagnostics

**Settings → Diagnostics** is for super admins, and for people with the **Support** role on a client (who see that client only). Click a section's heading to fold it away.

- **Snapshot:** the TIDE version, database schema, clients and their destinations (with whether each SIEM answered at the last sync), and recent errors from the log.
- **Checks:** **Run all checks**, or one, for every client or one. Each finding says what it means and what to do. Checks only read data. The two database health checks (a client's database, and TIDE's own) copy the database and test every table's indexes on the copy, so they take a while on a large database and run only on their own **Run**.
- **Look up:** everything TIDE holds for one rule, user or destination, with names and spaces shown exactly as stored, so stray spaces or invisible characters are marked.
- **Memory** (super admins only): the host's CPUs and memory, how much TIDE uses, and each open database: how much it holds in memory against its limit (`TIDE_DUCKDB_MEMORY_LIMIT`, see [Settings](CONFIGURATION.md#optional)), its temporary files, its file sizes and the tables it holds most rows in; and how many out-of-memory errors ([D566](ERRORS.md#d566)) there were in the last 24 hours, and how many times a checkpoint was put off. A client's database is listed while the client is in use.
- **Sync activity:** every rule and Threat Landscape sync for the last 90 days (a rule sync that ran the checks too is **Rule sync and checks**), with the error code of one that failed or missed a destination, and **Retry**. A rule sync's time opens **Steps of this sync**: each step, such as reading a space's rules from Kibana, the field catalogue, alert counts or Elastic's validator, with what it covered and how long it took, so you can see where a slow sync spends its time.
- **Recent errors:** the newest errors in TIDE's log, each with its [error code](ERRORS.md), and how many of each code there were in the last 24 hours. Each code links to what it means. A check whose findings are an error, such as a client's missing database file (D404), names its code too.
- **Fixes:** some checks offer a fix. Fixes are off for every client until a super admin turns on **Allow diagnostic fixes** for it. A fix shows what it will change first, copies the client's database to `data/diagnostics-backups/` before changing anything, and can be undone.
- **Database files with no client:** database files in `data/` that belong to no client, such as those of a client deleted before TIDE 6.4.0 (which left them behind) or an old CTI database. **Delete these files** lists them again and, once you type the word it asks for, deletes them for good (super admins only).
- **What the browser security policy blocked:** TIDE tells browsers which scripts, styles and connections its pages may use (a Content-Security-Policy), and browsers block anything else. They report what they block to TIDE, which lists it here (and logs it the first time). Report what is listed from TIDE's own pages; something from a browser extension (`chrome-extension`, `moz-extension`) can be ignored. If the policy stops something in TIDE working, set `CSP_MODE=report-only` in `.env` (see [Settings](CONFIGURATION.md#optional)) until a release fixes it. Once what is listed is dealt with, **Clear this list** empties it (super admins only); a browser reports anything the policy still blocks again.
- **Access:** who has Platform Admin and who has Support on each client (super admins only).
- **Query:** run a read-only SQL statement against TIDE's own database or a client's, and save the ones you use again (super admins only). It runs on a copy of the database, so it never changes or holds up the live one.

Every check, look-up, fix and access change is recorded in the audit log.

---

## Troubleshooting

| What you see | What to do |
|--------------|------------|
| A rule sync **Failed** or **Partly done** | Read the reason under Rule Health's title: it ends with an [error code](ERRORS.md). Usually a SIEM was unreachable ([S503](ERRORS.md#s503)) or refused its API key ([S401](ERRORS.md#s401)): check it with **Test connection** in the SIEM's dialog in Management → Integrations, then click **Retry**. |
| A rule sync shows **Interrupted** | TIDE restarted during it. Click **Retry**. |
| A rule sync takes a long time | In **Diagnostics → Sync activity**, click its time: **Steps of this sync** shows which step took it. A step that asks Kibana or Elasticsearch is waiting for their answer; check them, or report the steps with the TIDE version. A sync asks them several things at once ([`TIDE_SYNC_PARALLEL`](CONFIGURATION.md#optional)), so these steps' times overlap and can add up to more than the sync took. |
| A rule sync shows **Done, steps failed** | The rules were read, but a step afterwards failed; the result says which and why. Click **Retry**. If it fails again, report the error from **Diagnostics → Sync activity** with TIDE's log from that time. |
| Diagnostics shows **A database stopped after a DuckDB fatal error** ([D560](ERRORS.md#d560), [D561](ERRORS.md#d561)) | DuckDB stopped a client's database, so TIDE restarted itself, which repairs the rule history indexes. If that client's pages work, nothing more is needed. If they say its database stopped, a second error came within 10 minutes and TIDE didn't restart again: restart it with `docker compose restart tide-app`, and if it happens again, back up the data folder and report the error. |
| Rules show **SIEM offline** | That destination didn't answer at the last sync; hover the badge for why, and its code. Fix the connection, then sync that destination. |
| A connector shows **Failed**, or **Sync threats** reports an OpenCTI error | Hover for the reason and its code (an I code, such as [I401](ERRORS.md#i401) for the token), fix the address, token or certificate in the connector's form, test it with **Test connection** (its card's **⋮**), then choose **Sync threats** again. |
| A certificate is refused ([S495](ERRORS.md#s495), [A495](ERRORS.md#a495) or [I495](ERRORS.md#i495)) | See [When a certificate is refused](CONFIGURATION.md#when-a-certificate-is-refused). |
| Scheduled rule-log exports or backups stopped | A background service isn't running ([T560](ERRORS.md#t560)); Diagnostics shows it. Restart TIDE: `docker compose restart tide-app`. |
| A backup failed | Management → Backups shows why. Usually the disk is short of space: free some, or keep fewer backups. |
| A page says **TIDE is starting or restarting** ([T503](ERRORS.md#t503)), or **TIDE didn't answer in time** ([T504](ERRORS.md#t504)) | TIDE itself isn't answering, so nginx says so. T503 reloads itself every 10 seconds: wait for it, as after an upgrade or the maintenance window's restart. If it doesn't come back, see the next row. For T504, try again; if every page hangs, `docker compose restart tide-app`. |
| TIDE doesn't come up after a restart | Run `docker compose logs -f tide-app`. A large client database can make the first start after an upgrade slow; wait for `Application startup complete`. If it stops at an error with a code, such as [T460](ERRORS.md#t460) or [D563](ERRORS.md#d563), the error's `fix` field says what to do. |
| A message ends with an error code, such as (D500) | Look the code up in [Error codes](ERRORS.md), which says what to do. If you report it, give the code, and the reference if the message has one. |
| Anything else | Open **Diagnostics** and click **Run all checks**. |

### Logs

TIDE's log is `data/log/tide.log`; `docker compose logs -f tide-app` shows it live. Each sync writes one entry when it starts and one when it ends, with the same result and reason shown on screen.

Each error in the log has its [error code](ERRORS.md) in its `code` field and the request it happened in in `request_id`: a message's reference is that request id, so searching the log for it finds the error.

For a read-only summary of TIDE's databases, safe to run while TIDE is in use:

```bash
docker exec tide-app python -m app.scripts.diag_sync --state
```
