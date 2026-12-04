# Operation Tinsel Breach: answers

The answers to [the questions](questions.md). For each, how to find it in Elastic, and what TIDE does with it: the rule that catches that step, or how to build one. [How to read the searches](../searches.md) is the same for every scenario.

Every answer and search here has been checked against a replay of this scenario at each noise level. The notes headed **With TIDE** are for the Sim Admin, not the players: they say which of the scenario's rules ([rules.toml](rules.toml)) catches each step, and how to catch the steps none of them does.

The attack, in short: a fake wish list from `timmy.7@northpole-gifts.xyz` reaches Santa's shared mailbox at 02:14. Barnaby (`barnaby.elf`) opens its link on ELF-WS-04 at 02:16, and at 02:17 runs `WishList_Viewer.exe` from Edge, which beacons to `c2.krampus-lair.org` on port 8443. From 02:29 the attacker looks round, is refused by NICE-DB-01 as Barnaby, finds the service account `svc_sleigh_sync`'s password saved on the workstation, and logs on to the database server with it. At 02:41 they set 14 children from NAUGHTY to NICE, and at 02:46 delete the application's record of it.

## Answers at a glance

| # | Answer |
|---|---|
| 1 | timmy.7@northpole-gifts.xyz |
| 2 | http://northpole-gifts.xyz/wish?id=8841 |
| 3 | barnaby.elf on ELF-WS-04 |
| 4 | `C:\Users\barnaby.elf\AppData\Local\Temp\WishList_Viewer.exe`, MD5 a0fe913193a3726eed1ca41e78801e59, SHA256 b41f983cc7f5a403e7639b05625c7715b288285a9638d48a94045670c1072175 |
| 5 | 198.51.100.77, port 8443 |
| 6 | SleighBeacon/1.0 |
| 7 | NICE-DB-01, 10.24.50.10 |
| 8 | svc_sleigh_sync |
| 9 | 14; CHILD-9042 first |
| 10 | `DELETE FROM dbo.audit_history WHERE table_name = 'nice_list_2026' AND changed_at >= '2026-12-08T02:41:00'` |

---

### 1. The sender

**Answer: timmy.7@northpole-gifts.xyz**

Santa's shared mailbox gets letters all night, each answered by an auto-reply. Some carry a link, nearly all to toy shops over HTTPS. One, *My Secret Xmas List!!* at 02:14:07, links over plain HTTP to `northpole-gifts.xyz`: the domain it was sent from, a name made to look like the company's own. It came from 203.0.113.42, the address its link points to.

```kql
event.dataset : "sim.mail_gateway" and email.direction : "inbound" and url.domain : *
```

```esql
FROM logs-sim.mail_gateway-botes
| WHERE email.direction == "inbound" AND url.domain IS NOT NULL
| STATS letters = COUNT(*), first_seen = MIN(original_timestamp) BY url.scheme, url.domain, email.from.address
| SORT url.scheme, url.domain
```

**With TIDE:** no rule in the set reads the mail gateway's log, and the baseline marks the step a known gap: mail filtering was left to the gateway, which passed the message as clean (`mail_gateway.verdict`). A custom rule on inbound links to a domain that borrows the company's name, other than its own, would have caught it. In this data it matches only the wish list:

```kql
event.dataset : "sim.mail_gateway" and email.direction : "inbound" and url.domain : *northpole* and not url.domain : *.northpole.local
```

### 2. The link

**Answer: http://northpole-gifts.xyz/wish?id=8841**

The gateway keeps the first link it finds in a message in `url.original`. ELF-WS-04 asked for the same address at 02:16:51, and the page then had Edge fetch `/wish/WishList_Viewer.exe`: a different address, so the email's own record is the one to go by.

```esql
FROM logs-sim.mail_gateway-botes
| WHERE email.from.address == "timmy.7@northpole-gifts.xyz"
| KEEP original_timestamp, email.subject, url.original, source.ip
```

```kql
event.dataset : "network_traffic.http" and url.domain : "northpole-gifts.xyz"
```

### 3. Who ran the payload

**Answer: barnaby.elf on ELF-WS-04**

At 02:16:51 Outlook on ELF-WS-04 started Edge with the wish list's link (Sysmon's process start, event 1, whose parent is `OUTLOOK.EXE`); at 02:17:21 Edge started `WishList_Viewer.exe` as `barnaby.elf`. Edge starts copies of itself all the time, one for each tab, so leave those out:

```esql
FROM logs-windows.sysmon_operational-botes
| WHERE event.code == "1" AND process.parent.name == "msedge.exe" AND process.name != "msedge.exe"
| KEEP original_timestamp, host.name, user.name, process.name, process.executable
| SORT original_timestamp
```

```kql
event.dataset : "windows.sysmon_operational" and event.code : 1 and process.parent.name : "OUTLOOK.EXE"
```

**With TIDE:** *Suspicious Temp Binary Execution from Browser* (custom) is an EQL rule: a browser starting a program from a user's Temp folder. It fires once, on `WishList_Viewer.exe` at 02:17:21; the programs Edge starts in the routine traffic run from its own folder under Program Files. In your own TIDE, **Rule Health → Create rule** makes one like it, and **Test** in its rule window shows what it would have found before anyone relies on it.

### 4. The binary and its hash

**Answer: `C:\Users\barnaby.elf\AppData\Local\Temp\WishList_Viewer.exe`, MD5 a0fe913193a3726eed1ca41e78801e59** (SHA256 b41f983cc7f5a403e7639b05625c7715b288285a9638d48a94045670c1072175; either hash is right)

Sysmon's process start keeps the file's hashes. Its own description of itself gives it away: its original name is `SleighBeacon.exe`, and its company `krampus_0x`.

```esql
FROM logs-windows.sysmon_operational-botes
| WHERE event.code == "1" AND process.name == "WishList_Viewer.exe"
| KEEP original_timestamp, process.executable, process.hash.md5, process.hash.sha256, process.pe.original_file_name, process.pe.company
```

```kql
event.dataset : "windows.sysmon_operational" and event.code : 11 and file.name : "WishList_Viewer.exe"
```

**With TIDE:** a hash is an indicator worth keeping, but the cheapest thing for an attacker to change. A program whose original name (`process.pe.original_file_name`) isn't the name it was saved under is a better sign, and outlasts the hash.

### 5. The command and control server

**Answer: 198.51.100.77, port 8443**

Sysmon's network connection events (event 3) show `WishList_Viewer.exe` connecting to 198.51.100.77 on port 8443 at 02:17:23, and about once a minute after. The sensor's DNS shows ELF-WS-04 looking up `c2.krampus-lair.org` just before, and that it resolved to that address.

```esql
FROM logs-windows.sysmon_operational-botes
| WHERE event.code == "3" AND process.name == "WishList_Viewer.exe"
| STATS connections = COUNT(*), first_seen = MIN(original_timestamp) BY destination.ip, destination.port
```

```kql
event.dataset : "network_traffic.dns" and dns.question.name : "c2.krampus-lair.org"
```

**With TIDE:** no rule in the set catches the beacon, so the baseline shows the step uncovered. A rule on a program in a user's Temp folder connecting out of the network would. In this data it matches only the beacon:

```eql
network where host.os.type == "windows" and event.type == "start" and process.executable : "?:\\Users\\*\\AppData\\Local\\Temp\\*" and not cidrmatch(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
```

### 6. The beacon's user agent

**Answer: SleighBeacon/1.0**

The sensor decrypts outbound HTTPS, so it sees each request to the C2 server: a `POST` to `/sleigh/checkin` at 02:17:23, whose body names the workstation, its user and `krampus_0x`, then a `GET` of `/sleigh/tasks` about once a minute, and a `POST` to `/sleigh/results` after each command. Every one says `SleighBeacon/1.0`. The server's certificate is its own (`tls.server.issuer` is `CN=c2.krampus-lair.org`). Two of the network's own programs have names like it: SleighRoute, the route planner, and SleighSync, the toy-inventory sync.

```esql
FROM logs-network_traffic.http-botes
| WHERE destination.ip == "198.51.100.77"
| STATS requests = COUNT(*) BY user_agent.original, http.request.method, url.path
```

```kql
event.dataset : "network_traffic.http" and user_agent.original : Sleigh*
```

**With TIDE:** a user agent makes an easy rule, and an easily dodged one. A web server with a certificate issued by itself, on a port other than 443, says more about it than its user agent does.

### 7. The database server

**Answer: NICE-DB-01, 10.24.50.10**

From 02:31:37, `sqlcmd` on ELF-WS-04 connects to the SQL Server port, 1433, on `NICE-DB-01.northpole.local` (10.24.50.10), five times. The sensor's DNS shows the lookup, and the server's own Security log answers from 10.24.50.10.

```esql
FROM logs-windows.sysmon_operational-botes
| WHERE event.code == "3" AND host.name == "elf-ws-04" AND destination.port == 1433
| STATS connections = COUNT(*), first_seen = MIN(original_timestamp) BY process.name, destination.domain, destination.ip
```

```kql
event.dataset : "network_traffic.dns" and source.ip : "10.24.12.14" and dns.question.name : NICE-DB-01*
```

### 8. The service account

**Answer: svc_sleigh_sync**

NICE-DB-01 refused `barnaby.elf` from ELF-WS-04 at 02:31:37 (4625: *The user has not been granted the requested logon type at this machine*). At 02:32:20 the attacker ran `cmdkey /list`, which shows the passwords Windows has saved, and from 02:33:04 NICE-DB-01 let `svc_sleigh_sync` in from ELF-WS-04 (10.24.12.14) four times, with NTLM. The same account logs on every five minutes from APP-SYNC-01 (10.24.30.21) with Kerberos: that is the toy-inventory sync, and it is what the attacker's logons hide among.

```esql
FROM logs-system.security-botes
| WHERE host.name == "nice-db-01" AND event.code IN ("4624", "4625")
| STATS logons = COUNT(*), first_seen = MIN(original_timestamp) BY event.code, user.name, source.ip
| SORT first_seen
```

ELF-WS-04's own Security log has the other side: event 4648, Barnaby's session using `svc_sleigh_sync`'s credentials (`user.target.name`) for NICE-DB-01, from `SQLCMD.EXE`. That is the password saved in Windows Credential Manager.

```kql
event.dataset : "system.security" and host.name : "elf-ws-04" and event.code : 4648
```

**With TIDE:** *Anomalous Workstation-to-DB Service Account Logon* (custom) fires on each of the four logons, and never on the sync's: it looks for a service account logging on to NICE-DB-01 over the network from the workstation network, 10.24.12.0/24. The step before it, `cmdkey /list`, is caught by Sigma's *Potential Reconnaissance For Cached Credentials Via Cmdkey.EXE*, which the set doesn't run: in your own TIDE, find it in **Sigma Rules** and convert it for your SIEM.

### 9. The children moved to the nice list

**Answer: 14; CHILD-9042 first**

Three things update `nice_list_2026`: the review app (`svc_nicelist_web`, from APP-WEB-01) adds reviewers' notes, the toy-inventory sync (`svc_sleigh_sync`, from APP-SYNC-01) gives children their toys, and the attacker. Only the attacker's statements set a status: 14 from ELF-WS-04's address at 02:41:02, each `UPDATE dbo.nice_list_2026 SET status = 'NICE' WHERE child_id = '…' AND status = 'NAUGHTY'`.

```esql
FROM logs-sim.db_audit-botes
| WHERE event.action == "UPDATE" AND db.sql.table == "nice_list_2026"
| EVAL sets_status = db.statement LIKE "*SET status = 'NICE'*"
| STATS updates = COUNT(*), first_seen = MIN(original_timestamp) BY user.name, source.ip, sets_status
```

The first was CHILD-9042. At 02:36 the attacker had looked a child up by name, `'Timmy Turner%'`: CHILD-9042 is Timmy Turner-Vance, and the wish list came from `timmy.7`.

```esql
FROM logs-sim.db_audit-botes
| WHERE event.action == "UPDATE" AND db.statement LIKE "*SET status = 'NICE'*"
| GROK db.statement "child_id = '(?<child_id>[^']+)'"
| SORT original_timestamp
| KEEP original_timestamp, child_id, user.name, source.ip
| LIMIT 3
```

**With TIDE:** *Bulk Nice-List Status Modification* (custom) is a threshold rule: 10 or more statements changing a status in `nice_list_2026` from one `user.name` and `source.ip`. It fires once, on `svc_sleigh_sync` from 10.24.12.14. The sync's own updates never change a status, so they never count towards it.

### 10. Covering their tracks

**Answer: `DELETE FROM dbo.audit_history WHERE table_name = 'nice_list_2026' AND changed_at >= '2026-12-08T02:41:00'`**

At 02:46:30 the attacker deleted the 14 rows the application's `audit_history` table had kept of the changes. SQL Server's own audit, sent to Elastic as each statement ran, still has them. The toy-inventory sync deletes too, as `svc_sleigh_sync`: sent items from `dispatch_queue`, every quarter of an hour, from APP-SYNC-01.

```esql
FROM logs-sim.db_audit-botes
| WHERE event.action == "DELETE"
| KEEP original_timestamp, user.name, source.ip, db.sql.table, db.rows_affected, db.statement
| SORT original_timestamp
```

At 02:47:15 the scripts went too: `del /q` of the `nl_*.sql` files `sqlcmd` had run, in Barnaby's Temp folder.

```kql
event.dataset : "windows.sysmon_operational" and host.name : "elf-ws-04" and process.command_line : *nl_*
```

**With TIDE:** no rule in the set watches the database's audit tables, and the baseline marks the step a known gap. A custom rule on deletes from any table named for auditing would have caught it. In this data it matches only the attacker's:

```kql
event.dataset : "sim.db_audit" and event.action : "DELETE" and db.sql.table : *audit*
```
