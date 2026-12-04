# Operation Tinsel Breach: Santa's Workshop (8 December 2026)

It is 8 December 2026, and North Pole Logistics is at the height of its gift dispatch. Elastic watches its network through the night shift. At 02:14 UTC an email dressed up as a child's 3D wish list arrives in Santa's shared mailbox, santa@northpole.local. Barnaby, a logistics elf on the night shift, opens it. By morning, children on the Naughty-or-Nice list have changed sides, and the list's own change history says nothing about it. A threat actor who calls themselves Krampus_0x is suspected. Find out how they got in, how they reached the list, and what they changed.

| Data (`event.dataset`) | What it is |
|---|---|
| `sim.mail_gateway` | The mail gateway: each message to and from Santa's shared mailbox, with the first link it found in it |
| `windows.sysmon_operational` | Sysmon on the Windows workstations and servers: processes, network connections, files created |
| `system.security` | Windows Security event logs: logons, failed logons, logoffs, logons with explicit credentials |
| `network_traffic.dns`, `network_traffic.http` | The network sensor's DNS and web traffic. It decrypts outbound HTTPS, so it sees inside it |
| `sim.db_audit` | SQL Server's audit on the Naughty-or-Nice database server: each login and statement |

1. What email address sent the malicious Christmas wish list to `santa@northpole.local`?
2. What exact URL was embedded in the phishing email?
3. Which elf username and workstation hostname executed the downloaded payload?
4. What is the full file path and MD5/SHA256 hash of the malicious binary executed on the workstation?
5. What external IP address and destination port did the binary connect to for Command and Control?
6. What custom HTTP `User-Agent` string did the C2 beacon use?
7. Which internal database server hostname and IP address did the attacker pivot to?
8. Which service account was abused during lateral movement to `NICE-DB-01`?
9. How many records in `nice_list_2026` had their status changed to `NICE`, and what is the `child_id` of the first record modified?
10. What SQL statement did the attacker run at 02:46 UTC to cover their tracks?
