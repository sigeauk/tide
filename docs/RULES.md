# Rules

How to keep your detection rules healthy: syncing them from your SIEMs, reading and editing them, validating them, moving them between destinations, and taking updates from Elastic and Sigma. Read [Getting started](GETTING_STARTED.md) first for the controls every page shares.

## Where rules come from

TIDE reads your detection rules from each **SIEM destination** linked to the client: one space of one Elastic SIEM, or one agent group of a Wazuh manager, with a name and colour your administrator chose (for example *DM3-Prod*). The same rule can live at several destinations; each copy is its own rule in TIDE, shown with its destination's tag.

From Wazuh, TIDE reads the rules that carry an ATT&CK technique and your own rules (those in Wazuh's `etc/rules`); a destination with **Include every Wazuh rule** holds all of Wazuh's rules. Wazuh's rules name the techniques of an older ATT&CK release; where ATT&CK has since renumbered one, TIDE counts the current id and the rule's window says so under **About this rule**. TIDE only reads Wazuh: its rules are changed in Wazuh, and each sync brings the changes into TIDE, recorded in each rule's history.

TIDE gives each rule a **score** (0 to 100) for how well it is likely to work: whether its fields exist in the SIEM, how it is written, whether it has an investigation guide and ATT&CK techniques, and so on. Your administrator decides how many points each check is worth for the client. A check that doesn't fit the rule isn't counted: a machine learning rule has no query or timestamp override to judge, and a Wazuh rule is scored only on its ATT&CK techniques, author, description and whether it is enabled. For an indicator match rule, the fields checked include its indicator mapping: each field in its own indexes, and each indicator field in its indicator indexes.

## Rule Health

**Rule Health** lists every rule of the client, with figures across the top: **Enabled** (beneath: of how many rules), **Validated** (beneath: how many are due soon, expired or never validated), **Avg quality** (beneath: how many score high, medium, low or critical) and **Last synced**.

### Sync rules from your SIEMs

Who can: anyone who can edit Rule Health.

TIDE doesn't fetch rules by itself: sync when you want the latest.

- **Sync** reads every destination linked to the client. Hover over it to sync one destination only, for example **Sync *DM3-Prod* only**. One sync of a client runs at a time: pressed while another is running, it says it is waiting, then runs when that one has finished.
- **Sync** reads the rules only: a rule made or changed in Kibana is in TIDE, mapped and scored, within seconds. It doesn't check their data, alerts or exceptions: that is **Run checks**, on Rule Monitoring and Rule Tuning, which the [maintenance window](OPERATIONS.md#the-maintenance-window) also runs overnight. Rule Monitoring shows a new rule's findings from what the last checks found.
- **Sync with mappings** also asks each SIEM afresh which fields its indices hold, so the field checks in each rule's score are up to date. It takes longer on a busy SIEM; use it after index changes. A plain **Sync** keeps those answers and asks again by itself when they could be out of date.

**Last synced** shows when the rules were last synced. If a sync failed, only partly finished, was interrupted, or read the rules but then had a step fail, it says why and offers **Retry**, which runs the same sync again: with mappings if it had them.

A SIEM that can't be reached is skipped: its rules keep showing, marked **SIEM offline**, until a sync reaches it again.

### Find rules

Filter by **Search** (name, author, ID or ATT&CK technique), **SIEM** and **Status** (enabled or disabled; the page opens on **Enabled** unless a link names a filter). The other filters are under **Filters**, which says how many are set and stays open or closed as you left it: **State**, **Upstream**, **Type**, **Language**, **Tuning**, **Score** (with a range), **Validate** (with a date range) and **Last updated** (with a date range), and sorting by score, validation date, last update or **Name**. The number beside each choice is how many rules you would see by picking it, with your other filters as they are.

**Type** is the rule's type, as Kibana names it: **Custom query**, **Saved query**, **EQL**, **ES|QL**, **Threshold**, **New terms**, **Indicator match** or **Machine learning**, or **Wazuh rule** for Wazuh's. **Language** is its query language: **KQL**, **Lucene**, **EQL** or **ES|QL**, or **Wazuh XML**. Threshold, new terms and indicator match rules have a language too, so *Indicator match* with *Lucene* finds the indicator match rules written in Lucene. A machine learning rule has no language.

Under **Validate**, **Show** narrows the rules by where their validation stands, as the **Validated** figure counts them: **Validated**, **Due soon**, **Expired** or **Never validated**. Sorting by validation date always puts rules never validated last, so tick **Never validated** to see them; tick **Expired** as well for every rule that needs validating. A date range narrows the validated rules only: with **Never validated** ticked, rules with no date still show.

**Last updated** is when the rule was last changed in Kibana, by anyone. Sort **Oldest → Newest** to find the rules nobody has touched for longest, or set a date range, such as everything changed since your last review. A rule Kibana gives no date for (Wazuh's rules) sorts last and is left out by a date range. The table view has a **Last updated** column; hover over a date for the time, and see the rule's **History** for who made the change.

**State** is the badge each rule shows:

- **Unlinked**: found at the last sync, with no rule linked to it.
- **Linked**: found at the last sync, with a rule linked to it: a copy in another destination, or a duplicate in its own. Its badge is a chain.
- **SIEM offline**: its SIEM couldn't be reached at the last sync; shown from TIDE's last copy.
- **Deprecated**: no longer found in the SIEM.

Tick **Unlinked** and **Linked** together for every rule found at the last sync.

**Tuning** narrows the rules to those **Marked for tuning** (an open mark, see [Record an outcome](#record-an-outcome)), **Tuned in the last 30 days**, or with **No outcomes**: alerts closed in the client's outcome window, and no outcome for them from Kibana or recorded in TIDE.

A rule that [Rule Monitoring](#rule-monitoring) has found problems with shows how many of each kind on its card (in the table, under **State**): errors beside a red triangle, warnings beside an amber circle, and information (Info) beside a blue *i*. On a disabled rule they are grey, as they would stop it working only if it were switched on; problems with its rule id keep their colour, as they matter whether it runs or not. Hover over one to see them; the rule window's **Rule Monitoring** section has each in full. Muted problems aren't counted.

A rule that needs tuning shows a purple pill with sliders beside its problems, with how many reasons: a mark for tuning, and what [Rule Tuning](#rule-tuning) lists about whether it is worth its alerts, such as **Too many alerts**. Those aren't counted in the red, amber and blue pills. Hover for them; the rule window's **Tuning** section has them in full.

A rule with open GitLab issues about it, raised for the rule itself or raised in Rule Monitoring for a cause it has, shows how many beside the GitLab logo, in GitLab's orange. Hover for each one's number, title and assignee. Click it to open the issue in GitLab, or the rule's window when there are several. Once an issue is closed in GitLab it leaves the card; the rule's window still lists it for a week.

Under **Linked to**, pick a SIEM to narrow **Linked** to the rules linked to a copy there; picking one ticks **Linked** for you. For example, choose your production destination in **SIEM**, then your staging one under **Linked to**, to see the production rules that have a copy in staging.

The page's **⋮** menu switches between **Show as cards** and **Show as table**. In the table, click a heading to sort by it, drag a column's edge to resize it, and choose which columns show; **Reset table columns** puts them back. **Alerts (7 days)** is how many alerts each rule raised in the last 7 days, as of the last sync: sort by it to find the noisiest. **Not actionable** is the share of its alerts judged in the client's outcome window (30 days by default) that needed no action, once 10 were judged: from the [outcomes Kibana holds](CLIENTS.md#outcomes-from-kibana), or those recorded in TIDE for a rule with none from Kibana (see [Record an outcome](#record-an-outcome)).

## Rule Monitoring

**Rule Monitoring** lists what stops your rules working as they should, grouped by what causes it, so a problem many rules share is one thing to fix. Whether a rule is worth its alerts is [Rule Tuning](#rule-tuning)'s. It is as of each destination's last sync: every sync reads what Kibana says about each rule's last run, checks the rules against the SIEM's indexes and fields, and asks the SIEM for the newest event in the index patterns they search. An index pattern whose events were still arriving when TIDE last looked is asked about again once half the time you expect new data in has passed, so a source that stops is still found at the first sync after that time; **Sync with mappings** asks about every one. A rule you delete in TIDE, or move to another destination, leaves the list straight away; one deleted in Kibana leaves it at the next sync, or when you choose **Sync this rule** in its window. A problem you fix moves to resolved at the next sync that sees it fixed: an index pattern that matched no index is checked again at every sync, the fields an index maps once a day or straight away with **Sync this rule**, and a problem Kibana reported once the rule has run again since the fix.

- **What it finds:** an index pattern that matches no index, an index pattern whose data has stopped arriving (**No recent events in the index pattern**: an error when none of the rule's index patterns has recent events, so it can't raise alerts, and a warning when its other patterns still do), indexes missing the rule's timestamp override field (such as `event.ingested`), fields no index has (but not a field the rule doesn't need: one an EQL query marks optional, written `?field`, which Elasticsearch searches as empty, or one its query uses only as an alternative, which it matches without and which is listed as **Field in an alternative isn't in the index mappings**, as Info) or that have conflicting types, fields the indexes map but none of the last 7 days' events fills (**Field mapped but has no data**, checked once a day, or when you choose **Sync this rule**), enabled rules that have raised none for a long while (**No alerts for a long time**: by default none in 90 days for a rule enabled at least 30; not listed when a problem with its data or query already explains it, nor for a rule validated and not since expired or edited, which was shown to fire; see [Set how long a validation lasts](CLIENTS.md#set-how-long-a-validation-lasts) for the client's thresholds), spaces whose alerts TIDE couldn't read (**Alerts couldn't be read**: the SIEM's API key needs read access to them), queries Kibana can't parse or Elasticsearch refuses, queries Elastic's own validator can't parse or whose values don't fit their fields' types (**Query fails Elastic's validation**: custom rules are checked at each sync when their query, index patterns or the fields of their indexes changed; an error, or a warning when Kibana has run the query as it stands without error, so the rule still counts as effective; see [Checked with Elastic's validator](#checked-with-elastics-validator)), fields in none of Elastic's schemas that TIDE hasn't seen in the rule's indexes (**Field in no Elastic schema**, its field the cause; a field already listed under **Field not in the index mappings** isn't listed again), rules whose index patterns are an empty list with no data view, so Kibana searches every index (**Rule searches every index**, a warning: the rule still works, but its fields can't be checked, and the privileges error Kibana reports at each run because of the empty list isn't listed beside it), missing privileges, missed runs as Kibana reports them (**Runs were missed**; a run Kibana calls a success isn't listed, as in Elastic), searches getting slow before runs are missed (**Searches getting slow**: the median of the last 10 runs' search times at half the time between runs or more, or at 1 s or more and over twice what it was two weeks before, from the search times each sync records), schedules that leave part of each interval unsearched or too little look-back for late events, events arriving later than a rule looks back (**Events arrive later than the rule looks back**: measured at each sync on the last hour's events, for rules that search by when events happened, one finding for each rule naming each late index pattern; one searching by `event.ingested` isn't affected, and **Little or no additional look-back** isn't listed beside it), rules with more exception items than the client allows (**Many exceptions**, default over 10 across its own and shared lists), exception items whose every condition is a wildcard-only value, so they except every event with those fields (**Exception matches almost anything**), exception items added in the last 7 days (**Exception added recently**, as Info; each sync also records exception items added, removed or changed in the history of every rule using the list), rules naming an exception list Kibana says doesn't exist, often one deleted or a rule imported from elsewhere (**Exception list not in Kibana**, listed together for every rule naming the list; the sync carries on as usual), rules sharing a rule id, custom rules using one of Elastic's rule ids, custom rules linked to an Elastic rule they don't match, rule names that start or end with a space (**Rule name has spaces around it**, as Info), rules whose Elastic or Sigma original was updated and not reviewed (**Upstream update not reviewed**: by default after 30 days; a rule linked by hand, still to compare, isn't listed; Elastic's prebuilt rules with updates are one finding for each destination instead, as Info, under **Elastic's prebuilt rules have updates**, since Kibana updates them itself in Rules › Rule updates), rules whose original Elastic or SigmaHQ has deprecated (**Retired upstream**), and, when the client turns it on, enabled rules never validated, whose validation has expired under the client's validation policy, or that were edited since they were validated (**Validation expired or out of date**, as Info), changes TIDE made in Kibana but couldn't finish recording (a new rule id, a move, a restore), SIEMs that didn't answer, syncs that couldn't read every rule, a step of the last sync that failed (such as cleaning up score history), and destinations not synced for 7 days. Anything else Kibana reports goes under **Other Kibana errors**, in Kibana's words.
- **Wazuh destinations:** **Wazuh agents disconnected** lists a destination whose agents haven't reported to the manager within the client's **Expect new data every (hours)** window, naming them: an error when none has, as the destination is blind, and a warning when some still report. **Wazuh read incomplete** says the last sync read the destination's rules but couldn't read all of its agents, vulnerability findings or benchmark results, so its devices are as the last complete read left them. On [Rule Tuning](#rule-tuning), **Too many alerts** and **Alerts spiked** apply to every Wazuh rule; **No alerts for a long time** applies only to your own Wazuh rules, never to Wazuh's stock ruleset, most of which never fires. Kibana's own checks (runs, indexes, fields, exceptions) don't apply to Wazuh rules.
- **Who fixes** says who acts: **Engineer** (the indexes, pipelines and the SIEM itself), **Author** (the rule's query and schedule) or **TIDE** (something TIDE can fix, or a sync).
- Each issue opens to its causes, such as an index pattern or a field in a data stream, with how many rules each affects and for how long. Open a cause for its rules; click a rule to open its window. **Previous** and **Next** in the window step through the rules listed, each rule once though it may be listed under several issues, so you can work through a list without going back to it.
- **Search** and **SIEM** sit across the top; the other filters are under **Filters**, which says how many are set and stays open or closed as you left it.
- Filter by **Search**, **SIEM**, **Severity**, **Who fixes** and **Issue**; the number beside each choice is how many rules (or whole destinations) you would see by picking it, with your other filters as they are. **Rules** shows enabled rules, or **Include disabled** for what would fail if they were switched on. **Show** lists what is open, or what was fixed in the last 14 days. **Group by** lists by **Issue**, **Who fixes**, **SIEM / destination** or **Rule**. The page keeps your filters when it reloads, and each group stays open or closed as you left it.
- The cards count the **Rules needing action** (beneath: how many have errors, how many warnings only and how many only information, such as an expired validation; then how many of the enabled rules, and any disabled ones counted because of a rule id problem TIDE can fix; hover over it to see how many of each began in the last 7 days, once Rule Monitoring has a week of history, or until then the day it began), the **Things to fix** (beneath: the rules they are on, and who fixes them), what was **Resolved** in the last 14 days (beneath: the rules it was on), and when the client was **Last synced**. **Things to fix** and **Resolved** count causes: a missing index or field once, however many rules it affects, and a problem without a cause, such as one with a rule's id or its link to Elastic's rule, once per destination.
- What Rule Monitoring finds in the rules' data, alerts and exceptions is as of the last checks: the **Last synced** card says beneath when they ran. The page's **⋮** menu holds **Run checks**, which reads the rules again, then checks them all: whether their data is arriving, their alerts, exception lists and Elastic's validator. Hover over it to check one destination only. On a busy SIEM it takes minutes; once the rules are read, its progress says **Rules up to date**, and when it ends what it finds fixed moves to **Resolved recently**. The [maintenance window](OPERATIONS.md#the-maintenance-window) runs it overnight.

### Act on a cause

Open a cause for its actions. Anyone who can edit Rule Health can use them.

- **Raise issue** gives the cause as Markdown, to raise in GitLab or, with **Copy** in its corner, paste into a ticket or a chat: what is wrong, who fixes it, since when and what to do, then a table of what the person fixing it needs. An index or field problem is each index and field to fix on each SIEM, with how many rules it affects. Any other issue is its rules, with what was found on each; a rule in several destinations is one row naming them all. Anything that is the same on every row, such as the timestamp override field, is said once above the table instead.
- Where either can fix it (a field no index maps, a missing timestamp override field, a field Elasticsearch can't find), choose who it is **For**: the **Engineer** gets the indexes and fields to fix, the **Author** the rules and the fields each uses. It starts on whoever usually fixes that issue.
- An open issue has its own **Raise issue**, for all its causes at once, and **⋮ › Raise issue for all shown** does the same for every issue the filters show.
- **Raise in GitLab**, in the same dialog, opens it as an issue in one of the client's GitLab issues projects (see [Link GitLab projects](CLIENTS.md#link-gitlab-projects)): pick the project each time, optionally **Assign to** one of its members (it starts on **Nobody**), change the title or labels if you like, and **Raise issue**. The issue's description is the Markdown as the box holds it: you can change it first, for example to write above it what needs doing. TIDE adds who raised it and when. Each cause then shows a link to its issue, green while it's open in GitLab. Opening the dialog for a cause already raised lists its issues with their state in GitLab now, and **Add as a comment** adds the Markdown to one of them instead of raising another. Raising needs the same right as fixing (changing Rule Health).
- **Sync these rules** reads the cause's rules again from their SIEM, to see whether it is fixed; for a whole destination, **Run checks on this destination**.
- **Give them their own rule ids**, on **Custom rule using one of Elastic's rule ids**, gives every rule of the cause its own rule id in one go; **Finish them in TIDE**, on **Change not finished in TIDE**, finishes them all; **Remove the spaces**, on **Rule name has spaces around it**, renames them all in Kibana without the spaces, each recorded in its rule's History (one rule at a time: **Edit** it and take the spaces off its name). Each shows what it will do first, then its progress, with any rule that failed and why.
- **Compare them one by one**, on **Rules sharing a rule id in Kibana**, opens **Compare with the copy** for each rule of the cause in turn. Choose for each, or **Skip** it; what each choice did shows at the top of the next.
- **Expect new data every…**, on **No recent events in the index pattern**, sets how often new events should reach that index pattern: as the client expects (set on the client's page, every 24 hours unless changed; see [Set how long a validation lasts](CLIENTS.md#set-how-long-a-validation-lasts)), every so many hours or days for a source that sends now and then, or **Don't expect new data** for a retired source, which is then never listed. Add a note if you like. The list changes at once, from what the last sync found.
- **Mute cause…** mutes a cause you know about on every rule it affects, with a note (for example, an index not onboarded yet). It moves to **Muted** at the bottom of the list and isn't counted, until it affects more rules than when it was muted; then it comes back, saying so. **Unmute cause** puts it back at once.
- To mute one rule, use the bell at the end of its row, **Mute rule…**, and choose what to mute: **This problem on this rule**, or **Every problem on this rule, now and later**, each until you unmute it, or the problem's cause on every rule it affects, as **Mute cause…** does. Add a note if you like.
- Each row under **Muted** says why it is there. **Rule muted** says by whom, when and why, and its bell, **Unmute rule**, unmutes it. **Muted with its cause** is lifted by **Unmute cause**: above the rows, or on the row itself when you group by rule. A rule muted with its cause can be muted on its own too, so it stays muted if the cause comes back.
- Where TIDE can fix it, the rule's row has the fix: **Give it its own rule id** for a custom rule using one of Elastic's rule ids (TIDE still shows Elastic's updates for it), or **Unlink from Elastic** if it isn't Elastic's rule (which also gives it its own rule id), **Compare with the copy** where Kibana holds a custom copy beside Elastic's rule, **Compare with *Elastic*** for a rule linked to an Elastic rule it doesn't match (both below), and **Finish in TIDE** where Kibana made a change (a new rule id, a move, a restore) but TIDE couldn't record it.

## Rule Tuning

**Rule Tuning** lists the rules whose alerts need tuning, one row per rule, the costliest first: the alerts a day that don't need action. A rule's alerts a day count in full until at least 10 of its alerts are judged, since an alert nobody judged costs an analyst as much. A rule is listed when someone marked it for tuning (see [Record an outcome](#record-an-outcome)), or when a sync found one of the reasons below on it, enabled; they are listed here only, as whether a rule works is [Rule Monitoring](#rule-monitoring)'s. Muted findings aren't counted.

A rule's outcomes are those [Kibana holds](CLIENTS.md#outcomes-from-kibana) for its closed alerts (their tags, and the outcome of the case they were closed in), over the client's outcome window (30 days by default). For a rule with none from Kibana, those people recorded in TIDE count instead.

- **What it finds:** rules raising more alerts than the client allows (**Too many alerts**, from the alerts each sync counts), rules whose alerts jumped (**Alerts spiked**: today or yesterday over three times the rule's usual day of the two weeks before, and at least 50, naming the last change TIDE recorded to the rule in that time), rules that reached Kibana's maximum alerts per run (**Reached the maximum alerts per run**), the same detection deployed twice in one space (**Same detection deployed twice**: enabled rules with the same type, query, index patterns and the settings that decide what matches, such as a threshold, under different names or rule ids; the query is the cause, and copies linked to each other with **Add link** aren't listed). See [Set how long a validation lasts](CLIENTS.md#set-how-long-a-validation-lasts) for the client's thresholds.
- **Alerts stopped after a change** lists an enabled rule that averaged at least 5 alerts a day in the two weeks before an edit, an exception or an update merged in the last 30 days, and has raised none in the 3 or more full days since, naming the change: it may have been tuned into silence. It isn't listed when a problem with its data or query already explains the silence. **Alerts left open** lists one whose alerts of 8 to 30 days ago are mostly still open in Kibana (at least 50, and 80%): nobody closes or acknowledges them. The client can turn it off on its page; alerts left open in a case that was closed aren't counted. **Tuning didn't help** lists one marked as tuned 14 or more days ago whose alerts a day not needing action (or its alerts a day, with too few outcomes recorded) fell by less than half since.
- A rule marked as a building block (**Mark all generated alerts as building block alerts**, under **Building block** in the rule form, as in Kibana) isn't judged on its alerts: its alerts feed other rules, and Kibana keeps them off the Alerts page. So none of the findings about how many alerts a rule raises, or that it raises none, is listed for it (**Too many alerts**, **No alerts for a long time**, **Alerts spiked**, **Alerts stopped after a change**, **Alerts left open**), and its alerts don't count in its space's. Everything about whether it works still is. Its window's **About this rule** says **Building block**.
- From what its alerts turned out to be, by the [outcomes Kibana holds](CLIENTS.md#outcomes-from-kibana), or those recorded in TIDE for a rule with none from Kibana, over the client's outcome window once 10 alerts were judged: **Mostly false positives** (half or more), **False positives from bad data** (a quarter or more, for the engineers), **Mostly expected activity** (benign true positives, 80% or more), **Mostly duplicates** (half or more), and as Info **Often undetermined** (half or more of every outcome) and **No true positives** (none of 50 or more judged in 90 days). The client sets the shares on its page. **Cases couldn't be read** lists a destination whose closed cases the SIEM's API key can't read.
- **Marked for tuning** lists the rules someone marked for tuning in their window, enabled or not (see [Record an outcome](#record-an-outcome)). Its cause is the outcome most of the alerts recorded had, such as *Benign true positive*, so marks group by what is wrong; each lists who recorded what, and when. It goes once the mark is marked as tuned or dismissed. A mark for tuning is the **Engineer**'s when its outcome is *False positive (bad data)*, and the **Author**'s otherwise.
- The figures across the top count the **Rules to tune** (beneath: how many are marked by people, found from Kibana's outcomes and found by TIDE), the **Alerts a day from them** (beneath: their share of every alert in the destinations shown), how much of what was judged in the window was **Not actionable** (beneath: how many alerts were judged, and how many closed with no outcome), and the rules **Tuned** in the last 30 days (beneath: the alerts a day that saved, once 14 days have passed).
- Each row gives the rule, its destination, each reason (a mark with its outcome), its alerts a day over the last 7 days, its outcomes in the window (with the share not needing action, once 10 were judged, and whether they are Kibana's or people's), how many of its alerts closed with no outcome, who marked it and when, and its open GitLab issues. Click the rule to open its window.
- **Mark as tuned…** on a marked rule's row closes its mark, as in the rule window. **Raise issue** raises one for the rule, with its findings, mark and outcomes. The bell beside each of TIDE's reasons, **Mute rule…**, mutes it as on Rule Monitoring.
- **Search** and **SIEM** sit across the top; under **Filters** are **Reason**, **Who fixes**, **Source** (**People**: marked for tuning, or found from people's outcomes; **Kibana**: found from Kibana's outcomes; **TIDE**: found by TIDE), **Show** (open, or the rules tuned in the last 30 days, with how their alerts changed) and **Sort by**: the alerts a day not needing action, the alerts a day, the share of false positives, or the newest marks first.
- The page's **⋮** menu holds **Run checks**, as on Rule Monitoring: the alerts, outcomes and findings here are as of the last checks. It also holds **Raise issue for all shown**, which raises every tuning finding the filters show, as Rule Monitoring's does.

## The rule window

Click a rule to open its window. The header shows its score, destination, state, whether it came from Elastic's or the Sigma rules, severity and author, with **Validate** and the date it was last validated at the top right, and the rest of its actions in the **⋮** menu: **Edit**, **Sync this rule**, **Raise issue…**, **Record outcome…**, **Move**, **Duplicate**, **Compare**, **View in Kibana**, **Delete rule**, and **Restore** for a deprecated rule.

| Section | What it holds |
|---|---|
| **About this rule** | Its description, risk score, language, indexes and tags |
| **Rule logic** | Its query, highlighted |
| **Exceptions** | The items of each exception list it uses (its own, shared lists, Endpoint exceptions), as the last sync or **Sync this rule** read them: each item's conditions, who added it and when; one matching almost anything is marked, and one past its expiry no longer applies |
| **Investigation guide** | Its guide for analysts, formatted |
| **Rule Monitoring** | What [Rule Monitoring](#rule-monitoring) has found about whether it works, when it has found something: each problem, its cause, what was found, who fixes it and for how long, and any that are muted. The bell at the end of each, **Mute rule…**, mutes it as on Rule Monitoring, and **Unmute rule** unmutes one muted on its own; **Raise issue** raises one for the rule (see [Raise an issue for a rule](#raise-an-issue-for-a-rule)); a link opens Rule Monitoring on it |
| **Tuning** | Whether it is worth its alerts: what [Rule Tuning](#rule-tuning) lists for it, each with its bell, **Mute rule…**; its mark for tuning, with each entry (who, when, how many alerts, the outcome and the note); its outcomes in the client's window, from Kibana or else recorded in TIDE, with the share not needing action once 10 alerts were judged, each source's own (**Alert tags**, **Cases**, **Closing reasons**, **People**), how many closed with no outcome, and the last true positive; its latest closed cases, each with its outcome and a link to it in Kibana (a case holding other rules' alerts says its outcome isn't counted); and its past tunings, with how its alerts a day changed after 14 days, and marks dismissed. **Record outcome…**, **Mark as tuned…**, **Dismiss…** and **Raise issue** (see [Record an outcome](#record-an-outcome)) |
| **GitLab issues** | The GitLab issues about it, when it has some: raised for it, or in Rule Monitoring for a cause it has, while open and for a week after they close, with their state and assignee as GitLab had them at the last sync, or the last **Sync this rule** |
| **Last run** | How its last run in Kibana went, how often it runs, how far back it looks, its search time at each run TIDE recorded (with the median and its share of the time between runs), and **Test** |
| **Score breakdown** | Each check, with the points earned out of its maximum; hover a check for how it is judged |
| **Rule score over time** | Its score each day |
| **Alerts** | How many alerts it raised each of the last 30 days (UTC; hover a bar for the day), how many of those are open, acknowledged and closed, what its closed alerts turned out to be by the [outcomes Kibana holds](CLIENTS.md#outcomes-from-kibana) and how many had **No outcome**, and its total over 90 days, as of the last sync |
| **History** | Edits, validations, outcomes recorded, marks for tuning, moves, merges and syncs, with who and when, filterable |
| **Field mappings** | Each index pattern it searches, whether the SIEM has an index it matches, and the fields the rule uses there: found (with its type), not in that index, or N/A for a field the rule doesn't need (an optional EQL field, or an alternative its query matches without) that no index has. A rule with no index patterns or data view of its own is checked against its space's default index patterns, which Kibana searches for it |
| **MITRE ATT&CK** | The ATT&CK techniques it carries |
| **Covers** | The baseline techniques it is mapped to, on which systems; click one to open it |
| **Linked** | The rules linked to it: its copies at other destinations, and duplicates linked to it |
| **Upstream** | Whether Elastic or Sigma has a newer version of the rule it came from |
| **References**, **Rule ID** | Its references, and its IDs |

### A Wazuh rule's window

A Wazuh rule's window shows what Wazuh has: in **About this rule** its **Level**, **File**, groups and compliance tags (such as PCI DSS and GDPR), and in **Rule logic** its XML, read from Wazuh as the window opens and highlighted as a query is (with **Copy**), then the rule it follows (click its number to open it), how often that must match and in how long, and the fields it matches. Its **Alerts** are those of the destination's agents; Wazuh alerts have no open, acknowledged or closed state.

Its rules are changed in Wazuh, so the window has no **Edit**, **Move**, **Duplicate**, **Compare**, **Last run**, **Upstream** or **Linked**, and offers **Delete rule** only once Wazuh no longer has the rule. **Sync this rule** reads its whole destination from Wazuh again, which gives its rules all at once.

### Raise an issue for a rule

**Raise issue…** in the rule window's **⋮** menu, or **Raise issue** in its **Rule Monitoring** section, opens the same dialog Rule Monitoring uses (see [Act on a cause](#act-on-a-cause)), for this rule: the Markdown is the rule (its name, rule id, destination and a link to it in Kibana), then each of its Rule Monitoring problems that isn't muted. A rule with no problems can have an issue too, for anything else, such as tuning it.

- Write what needs doing above the rule in the Markdown box: what the box holds is the issue's description. The title starts as the rule's name.
- Pick the project, optionally **Assign to** one of its members, and **Raise issue**. The issue then shows on the rule's card and in its window's **GitLab issues** section.
- The dialog lists the issues already about the rule; **Add as a comment** adds the Markdown, as you left it, to one of them instead of raising another.
- **Back to rule** returns to the rule's window.

To raise one for each of several rules, use bulk edit's **Raise issue** (see [Bulk edit](#bulk-edit)).

The issue for a rule marked for tuning also has its mark, with a table of each entry, and a table of the outcomes recorded in the last 30 days (see [Record an outcome](#record-an-outcome)).

### Record an outcome

Who can: anyone with write access to Rule Tuning, which every role has unless your administrator changes it in the client's roles.

Record what some of a rule's alerts turned out to be, so TIDE can show which rules need tuning: for alerts closed without a case, or an outcome Kibana can't hold. What you record counts towards a rule's shares only while Kibana holds no outcome for it in the window; it always shows in the rule's mark and **Tuning** section. Choose **Record outcome…** in the rule window's **⋮** menu or its **Tuning** section, then:

- **Outcome**: what the alerts were. Its meaning shows beneath it as you choose.
- **Alerts**: how many of the rule's alerts it covers.
- **Note**: anything worth knowing, for example *SCCM runs this hourly on the build servers*.
- **Needs tuning**: whether the rule needs changing. It starts ticked for an outcome that calls for tuning, beside who fixes it.

| Outcome | Means | Calls for |
|---|---|---|
| **True positive** | Malicious or unwanted activity the rule was written to catch | Nothing: the rule works |
| **Benign true positive** | The rule caught what it was written to catch, but the activity was expected or authorised (admin tools, scanners, backup jobs, a pen test) | An exception for the known-good host, user or process, or alert suppression |
| **False positive** | The rule fired on activity it wasn't meant to catch | A narrower query |
| **False positive (bad data)** | The alert came from wrong, incomplete or misparsed data | A fix to the pipeline, parser or mapping, by the engineers |
| **Duplicate** | Another alert or rule had already raised it | Alert suppression, or removing the duplicate rule |
| **Undetermined** | It couldn't be decided from the alert and the logs | A better investigation guide, or more context in the alert |
| **Test** | Raised by a test (a purple team exercise, an atomic test, a validation) | Nothing |
| **Missed detection** | The rule should have fired and didn't | A broader query, or the data it needs |

With **Needs tuning** ticked, the rule is marked for tuning: [Rule Monitoring](#rule-monitoring) lists it under **Marked for tuning**, its card shows the tuning pill, and Home lists it under **Rules to tune**. A rule has one mark at a time: more outcomes recorded with **Needs tuning** add to it. Everything recorded goes into the rule's **History**.

The **Tuning** section counts the outcomes recorded in the last 30 days. Once at least 10 of those alerts are judged (true positive, benign true positive, either false positive or duplicate), it shows the share not needing action.

Once the rule is changed, choose **Mark as tuned…** in its **Tuning** section. The dialog lists the changes the rule's History recorded since it was marked (edits, exceptions added or changed, updates merged); add a note to say what was done. TIDE keeps the rule's alerts a day over the 14 days before, and 14 days later the section shows how they changed, for example *Alerts a day 140 → 9 (−94%)*. If the rule needs no change after all, **Dismiss…** closes the mark with a note saying why.

A mark and the outcomes recorded go with the rule when it is moved to another destination; a copy leaves them with the original.

### Validate a rule

Validating records that someone checked the rule works. Click **Validate** in the rule window: it is marked validated now, by you. As the date ages, the validation turns from current to *due soon* to *expired* (your administrator sets how long each lasts), and the score reflects it.

To record many validations at once, use the page's **⋮ › Import validation file**, with a `checkedRule.json` file. Rules are matched by name. **Checked by** records them all under one name instead of each entry's own.

### Test a rule

In **Last run**, choose a time window in **Test against last** and click **Test**. TIDE runs the rule against that window in Kibana and shows what it would have found. The time it took is recorded as the rule's search time, which counts toward its score. A machine learning rule has no query to run, so it has no **Test**.

### Edit a rule

Who can: anyone who can edit Rule Health.

1. In the rule window, choose **⋮ › Edit**.
2. Change what you need. The form is in folding sections: **Define rule** (rule type, query language, index patterns, query, and a threshold, new terms or indicator match rule's own settings), **About rule** (name, severity, risk score, description, author, tags, **Building block**, timestamp override, MITRE ATT&CK techniques, highlighted fields, investigation guide), **Schedule** (how often it runs, how far back it looks) and **Action** (whether it is enabled).
3. Give a **Reason for change**. Every edit needs one; it is kept in the rule's History.
4. Click **Save**.

Only what you change is sent to Kibana, onto the rule as Kibana holds it at that moment. If someone changed the same field in Kibana since TIDE last synced it, nothing is saved: the form says which field, and TIDE loads Kibana's version so you can check it and make your change again. A changed query is checked first (see [Checked with Elastic's validator](#checked-with-elastics-validator)). Editing a rule changes only that copy, never a rule linked to it.

A rule keeps its **Rule type** once it is made, as in Kibana, except that a custom query, EQL and ES|QL rule can become one of the others by changing its type (Kibana makes it again, keeping its history in TIDE). Filters set in Kibana are shown under the query and kept as they are.

A rule that searches a data view shows its **Data view** in place of index patterns: Kibana searches the data view, not index patterns. To search index patterns instead, tick **Use index patterns instead**. It fills in the data view's patterns for you to change, and saving switches the rule to them; its History names the data view it searched before. Taking index patterns from a linked rule ([Compare and merge linked rules](#compare-and-merge-linked-rules)) or from an update ([Updates from Elastic and Sigma](#updates-from-elastic-and-sigma)) switches it the same way.

Editing one of Elastic's prebuilt rules keeps it as Elastic's rule, so TIDE still shows when Elastic has an update for it. Kibana marks it as customised. When Elastic's next update for it is installed in Kibana, Kibana merges your change with Elastic's, or replaces it with Elastic's version, depending on your Elastic licence. The form says so above **Save**. Older versions of Kibana refuse changes to prebuilt rules; the form then shows Kibana's reason.

### Create a rule

Use the page's **⋮ › Create rule**. Choose the **Target SIEM / space**, a **Rule name**, the **Rule type** (**Custom query**, **EQL**, **ES|QL**, **Threshold**, **New terms** or **Indicator match**), the **Query language** and query, then fill in the rest as when editing, and click **Create rule**. **Index patterns** starts with the destination's default index (see [Link destinations to a client](CLIENTS.md#link-destinations-to-a-client)), or, when it has none, the index patterns its space searches by default in Kibana, and a rule needs some: with none, Kibana would search every index. A rule deployed from a library comes with its own index patterns, which may search every namespace on the SIEM; tick **Use the default index** to use the destination's default index in their place, and untick it to have them back. Editing a rule offers it too. An **ES|QL** rule takes none, since its query names its indexes. Editing a rule, its index patterns can be changed but not emptied. Rules converted from Sigma or deployed from Elastic's library open this same form, filled in (see [Sigma, Elastic & Hunting](LIBRARIES.md)).

### Checked with Elastic's validator

Before a rule is created, deployed, or saved with a changed query, TIDE checks its query with Elastic's own validator, the one Elastic checks its prebuilt rules with, against the fields of the destination's indexes:

- A query it can't parse, or with a value or comparison that doesn't fit its field's type, is named, saying where Elastic stops and why, and the rule is written anyway. When the client's page has **Stop saves Elastic's validator refuses** ticked (see [Rule Monitoring's settings](CLIENTS.md)), such a rule isn't written to Kibana, and the form says why.
- A field that is in none of Elastic's schemas (ECS, its integrations' and Endpoint's) and that TIDE hasn't seen in the rule's indexes is named, and the rule is saved anyway: it may be misspelled, or come from data the SIEM doesn't have yet.

An edit that doesn't change the query, its language, type or index patterns isn't checked. Rules changed in Kibana are checked at the next sync, and Rule Monitoring lists what Elastic finds. Elastic's conventions for its own rules, such as how rule ids and tags are written, aren't checked.

### Threshold and new terms rules

A **Threshold** rule alerts when its query matches a number of events or more. In **Define rule**:

- **Group by**: up to three fields (**Add field**), so the threshold counts each of their values on its own. Optional.
- **Threshold**: how many events. It starts at Kibana's 100.
- **Count**: a field and a number of **Unique values**, to alert only when the events have that many different values of the field or more. Optional.

A **New terms** rule alerts on a value it hasn't seen before. In **Define rule**:

- **Fields**: one to three fields (**Add field**). With more than one, it is their combination of values that is new.
- **History window size**: how far back a value counts as seen, as a number and s, m, h or d, such as *7d*.

As you type a field, TIDE suggests the fields it has checked in the rule's index patterns. The rule window's **Rule logic** shows these settings below the query. Alert suppression set in Kibana is kept as it is.

### Indicator match rules

An indicator match rule alerts when a field of your events matches a field of your threat indicators. Choose **Indicator match** as the **Rule type**, then, in **Define rule**, beside the index patterns and query of your events:

- **Indicator index patterns**: the indexes holding your indicators, such as `logs-ti_*`.
- **Indicator index query** and **Indicator query language**: which indicators to use. It starts as Kibana's, the last 30 days.
- **Indicator mapping**: a field of your events, and the indicator index field it matches. **AND** adds a field that must match as well; **OR** adds another group, any one of which is enough. As you type, TIDE suggests the fields it has checked in those indexes; you can type any other.
- **Indicator prefix override**, under **About rule**: where the matched indicator goes in the alert. Blank is Kibana's own, `threat.indicator`.

The rule window's **Rule logic** shows these settings below the query. Filters on either query, set in Kibana, are shown and kept as they are. Kibana 9 can also map a field that *does not match*; TIDE shows such an entry and keeps it, but doesn't add one.

### Duplicate a rule

Who can: anyone who can edit Rule Health.

In the rule window, choose **⋮ › Duplicate** to make a copy of the rule in its own destination, under a new rule id, as Kibana's Duplicate does. To copy it to another destination, use **Move** instead (see [Move or copy a rule to another destination](#move-or-copy-a-rule-to-another-destination)).

1. Choose what the copy takes from the rule's exceptions: **Duplicate rule and its exceptions** (its own exception list with every item; lists it shares with other rules stay shared), **Duplicate rule and its active exceptions** (the same, leaving out expired ones) or **Duplicate rule only** (none, not even the shared lists).
2. Tick **Link the copy to this rule** to work on a copy while the rule keeps running: each shows the other in its **Linked** section, so when the copy is ready you can compare the two and merge it onto the rule (see [Compare and merge linked rules](#compare-and-merge-linked-rules)), then delete the copy.
3. If the rule came from Elastic's or the Sigma rules, **Keep the link to its *Elastic* rule** is ticked: TIDE shows that rule's updates for the copy too. Untick it to make the copy your own rule.
4. Click **Duplicate**.

The copy is named after the rule with *[Duplicate]* at the end, and is disabled, so it doesn't run until you enable it. Its window opens, so you can edit it. It starts unvalidated and isn't mapped to any baseline technique; its History says which rule it was duplicated from.

### Enable or disable rules

Change **Status** in the rule's **Action** section when editing it, or use bulk edit's **Enable** and **Disable** for several.

## Moving, copying and linking

### Move or copy a rule to another destination

Who can: anyone who can edit Rule Health.

1. In the rule window, choose **⋮ › Move**.
2. Pick the **Target** destination.
3. Leave **Delete source after move** ticked to move the rule, or untick it to copy it. A copy keeps the source live and links the two.
4. Click **Move**.

A true move takes the rule's baseline mappings with it, so the techniques it covers stay covered.

The copy keeps the rule's actions (notifications and the like) only where the target has the same connector, or one of the same type and name. Any it couldn't take are named afterwards, so you can add them to the rule in Kibana.

The copy takes the rule's exceptions with it, every one with its comments, in one exception list of its own, which also holds the exceptions of any list shared in its space; a list shared by every space, such as Elastic Defend's, stays shared when the copy stays on the same SIEM. A rule that searches a data view is copied with the data view's index patterns (for example `logs-*`), since a data view belongs to one space and the target may not have it. If TIDE can't copy an exception list or read the data view, nothing is changed and it says why.

A rule under one of Elastic's rule ids, such as one of Elastic's prebuilt rules, is copied under a new rule id. Kibana can then still install Elastic's own rule in the target, and TIDE still shows Elastic's updates for the copy.

If Kibana made the move but TIDE couldn't record it, TIDE says so and the rule's window offers **Finish in TIDE**, which completes it without changing Kibana again. Moving it again, or the next sync of the target, also completes it.

### When the target already has the rule

A rule's ID is shared by every copy of it, so the target may already hold one with the same ID. TIDE never overwrites it. It asks instead:

- If the two are the same rule (index patterns and whether it is enabled aside): **Link them** for a copy, or **Move onto it** for a move, which deletes this copy and points its baseline mappings at the one already there.
- If they differ, the dialog shows how. **Copy under a new rule id** (*Move* under a new rule id, when moving) puts this rule beside the other with an ID of its own. **Compare and merge** opens Compare, when the two are linked.

### Link two rules yourself

In the rule window's **Linked** section, choose a destination, type a rule's name in **Add link**, pick it from the suggestions, and add it. The rule's own destination is last in the list, to link a duplicate beside it, for example. **×** on a linked rule removes the link (never the rule). A link within one destination changes no coverage; it lets you compare and merge the two.

### Compare and merge linked rules

1. In the rule window, choose **⋮ › Compare**, and pick the linked rule in **Comparing against** if it has several.
2. Compare shows each section that differs, **Inline** or **Side by side**, with a tick beside each.
3. To bring them in line, choose the **Direction** (which rule's version wins) and untick any section to leave as it is, for example keep your query and take the other's investigation guide.
4. To combine a section rather than take one side's, see [Combining a section](#combining-a-section) below.
5. Under **After merging**, keep both rules or delete one.
6. Click **Merge**.

With every section ticked and none combined, Merge copies the whole rule over.

## Updates from Elastic and Sigma

TIDE remembers which of Elastic's or the Sigma rules each of your rules came from, including Elastic's prebuilt rules installed by Kibana. When TIDE is upgraded with newer versions, the rules they changed are flagged.

- The **Upstream** filter on Rule Health shows **Elastic update available**, **Sigma update available**, **Up to date**, **Deprecated by Elastic**, **Deprecated by Sigma**, **No longer in TIDE's Elastic or Sigma rules** and **Your own rules**.
- The rule window's header shows **Elastic** or **Sigma** for a rule that came from either, after a symbol for where it stands: an arrow up for an update, an archive box when deprecated, a tick when up to date. Rule cards show it only for an update or a deprecation; hover for the details.
- The rule window's **Upstream** section says what changed, and **⋮ › Compare with *Elastic*** (or *Sigma*) shows your rule beside the new version.

To take an update:

1. Open **Compare with *Elastic*** (or *Sigma*). Each differing section has a tick.
2. Untick what you want to keep as it is. To keep your own items in a list and add Elastic's new ones, such as highlighted fields, tick your items too; see [Combining a section](#combining-a-section).
3. Click **Merge ticked sections**. Or click **Keep this rule as it is**. Either way the update is marked as reviewed, TIDE says what it did, and you are back in the rule's window, or in the list you opened the comparison from.
4. When nothing TIDE compares has changed (Elastic sometimes raises a version for something outside the rule itself), there is nothing to merge: **Move to version *N*** marks it. TIDE also does this by itself at each sync.

An Elastic prebuilt rule can take sections too: Kibana keeps it as Elastic's and marks it customised.

When the new version is another type of rule, such as a custom query rule that Elastic rewrote in EQL or ES|QL, its **Rule type**, **Query language** and **Query** go together: ticking one ticks the others. Kibana can't change a rule's type in place, so merging them deletes the rule in Kibana and creates it again under the same rule ID, with its exceptions, actions and whether it is enabled. Its past alerts stay. Elastic's prebuilt rules aren't re-created: install Elastic's update in Kibana (**Rules › Rule updates**) instead. Merging two linked rules of different types in **Compare** works the same way.

### Link a rule to the Elastic or Sigma rule it came from

TIDE knows a rule came from Elastic's or the Sigma rules when it deployed or copied it, or when the rule uses that rule's id. A copy made otherwise, such as with Kibana's Duplicate or by hand, is shown as your own. To see its updates, link it:

1. In the rule window's **Upstream** section, choose **Elastic** or **Sigma**.
2. Type the name of the rule it came from, or keep the rule's own name, which is filled in without Kibana's *[Duplicate]*, and pick it from the suggestions.
3. Click **Link for updates**.

TIDE doesn't know which version of that rule it was copied from, so it shows **Compare to confirm** rather than **Up to date**. Open **Compare with *Elastic*** (or *Sigma*) once: take what you want, or **Keep this rule as it is**. From then on TIDE shows its updates as for any other rule. When Elastic's rule differs from it in nothing TIDE compares, the next sync confirms it for you. **Unlink from *Elastic*** (or *Sigma*) undoes a link made by mistake.

### Combining a section

In **Compare** and **Compare with *Elastic*** (or *Sigma*), a ticked section is taken whole from the side that wins, unless you combine it:

- **A list** (highlighted fields, tags, MITRE ATT&CK, index patterns, filters, references, false positives, author): each item only one side has has a tick, and the merged rule has what is ticked, as well as what both have. To begin with, the winning side's items are ticked. To keep yours as well, tick them; to drop one, untick it, and it is struck through. A MITRE ATT&CK sub-technique brings its technique with it.
- **A text** (query, description, investigation guide, setup guide): **Edit result** opens a box holding the winning side's text. What you write there is merged, in place of either side's. **Discard edit** closes it again. A query or description can't be left empty.

In **Compare**, changing the **Direction** moves the ticks and the box's text to the other side, for each section you haven't touched. The rule's history says which sections were combined or edited.

### Rules linked to an Elastic rule they don't match

TIDE links a custom rule to one of Elastic's rules when it uses that rule's id, or was copied or deployed from it, and then shows Elastic's updates for it. A link found by the rule id can be wrong: the rule may only share the id, or have become another detection since. So at each sync TIDE compares every custom rule linked to an Elastic rule with that rule, and **Rule Monitoring** lists those whose rule type, query or filters differ under **Linked to an Elastic rule it doesn't match**. Their name, index patterns and timestamp override are each destination's own, so they don't count.

- **Compare with Elastic**, on the rule's row or in its window's **Upstream** section, shows the two side by side.
- **Keep the link** if it is a copy you changed on purpose: TIDE goes on showing Elastic's updates for it, and doesn't ask again.
- **Unlink from Elastic** if it isn't Elastic's rule: it becomes your own rule, and TIDE no longer shows Elastic's updates for it. This works for any custom rule linked to an Elastic rule, from its window's **Upstream** section too. A rule that uses Elastic's rule id is also given its own (below), since your own rule shouldn't hold Elastic's; otherwise nothing changes in Kibana.

### A custom rule using one of Elastic's rule ids

Rules moved, copied or restored by earlier versions of TIDE can be custom rules under the rule id of one of Elastic's prebuilt rules. While one is, Kibana can't install Elastic's own rule in that space, or installs it beside the custom one under the same rule id. **Settings → Diagnostics** lists them.

- In the rule's window, **Upstream** says so. **Give it its own rule id** creates the rule again in Kibana under a new rule id and deletes the original. TIDE keeps its history, links and baseline mappings, and still shows Elastic's updates for it.
- If it isn't Elastic's rule, **Unlink from Elastic** gives it its own rule id the same way, and TIDE no longer shows Elastic's updates for it. If Kibana can't give it one, the rule is still unlinked, and **Give it its own rule id** finishes the job.
- If Kibana made the change but TIDE couldn't record it, TIDE says so, and the rule's window offers **Finish in TIDE**, which completes it without changing Kibana again. The next sync of that destination also completes it.
- If Kibana no longer has the rule, TIDE marks it deprecated rather than changing it.

Kibana keeps the original's past alerts and runs with it; the rule under its new id starts without them.

### A custom copy beside Elastic's rule

Kibana can hold a custom copy beside Elastic's prebuilt rule under the same rule id, and now and then two custom rules under one rule id. TIDE holds one rule per rule id in a destination, so it shows only one of them, whatever their names: Elastic's prebuilt rule, or the older of two custom rules. **Rule Monitoring** lists it under **Rules sharing a rule id in Kibana**, naming the other. The two are usually the same detection, so with both enabled each alert is raised twice. Compare them before you choose.

- **Compare with the copy**, on the rule's row in **Rule Monitoring** or in its window's **Upstream** section, reads both rules from Kibana and shows how they differ, whether they detect the same thing (the same rule type, query, index patterns and filters), and which of them is enabled.
- **Delete the copy** deletes it in Kibana, after asking. Its past alerts stay there; the rule TIDE shows is not changed.
- **Keep both** gives the copy a rule id of its own, and TIDE then shows it as a rule of its own. A copy beside Elastic's rule still shows Elastic's updates; if it doesn't match Elastic's rule, **Rule Monitoring** says so (see above).
- **Keep both and disable Elastic's** (**Keep both and disable the original**, for two custom rules) does the same, then disables the rule TIDE shows.

Only the copy takes a new rule id: Elastic's rule always keeps Elastic's. If Kibana no longer has the copy, TIDE stops listing it.

## Bulk edit

1. On Rule Health, choose **⋮ › Bulk edit**.
2. Tick the rules, or tick the box at the top to select every rule the filters show.
3. Choose **Move**, **Enable**, **Disable**, **Validate**, **Sync**, **Give own rule id**, **Raise issue**, **Record outcome**, **Mark as tuned** or **Delete**. Move asks for a **Target destination**, and how to treat the rules' validation.
   - **Give own rule id** gives each selected custom rule that uses one of Elastic's rule ids a rule id of its own, as the rule window does. Selected rules that don't need one are left out, and the dialog says how many.
   - **Sync** reads each rule again from its SIEM, as **Sync this rule** does. A rule its SIEM no longer has is marked **Deprecated**, keeping its history, and is listed when the sync ends: a quick way to find which of a few rules is no longer in Kibana.
   - **Raise issue** raises a GitLab issue for each rule, titled with its name, as its window's **Raise issue…** does: pick the project, optionally **Assign to** and labels, and write a **Description** that goes above each rule. Rules that already have an open issue raised for them are left out, and the dialog says how many; up to 50 issues are raised at a time.
   - **Record outcome** records the same outcome, number of alerts and note on each rule, as its window's **Record outcome…** does, and **Mark as tuned** closes the mark on each rule that has one (see [Record an outcome](#record-an-outcome)). Both need write access to Rule Tuning, and change up to 500 rules at a time.
   - **Delete** removes the rules from TIDE. Tick **Also delete them from Elastic** to delete them in their SIEM too, which asks once more; otherwise a rule still in Elastic comes back at the next sync.
   - Wazuh rules are changed in Wazuh: **Move**, **Enable**, **Disable** and **Delete** leave them out, and the dialog says how many. **Sync** reads each Wazuh destination once.
4. Progress shows each rule by name, with any that failed and why. A Move that meets a rule already at the target moves the rest first, then asks about each that clashed.

**Exit bulk edit** returns to the list.

## Delete and restore

- **⋮ › Delete rule** removes the rule from TIDE straight away; a sync brings it back if it is still in Elastic. Tick **Also delete it from Elastic** to remove it from the SIEM too.
- A rule deleted in Elastic becomes **Deprecated** at the next sync. **⋮ › Restore** puts it back in Elastic, disabled, in the destination you choose in **Recreate in**. A rule under one of Elastic's rule ids comes back under a new one, keeping its history, links and mappings. If Kibana restored it but TIDE couldn't record that, the rule's window offers **Finish in TIDE**; restoring again completes it too, without creating the rule in Kibana twice.

## Find duplicate rules

**⋮ › Find duplicate rules** finds rules recorded more than once at the same destination. Choose which row of each group to keep, then **Merge selected groups**. Their baseline mappings move to the row you keep. Nothing is changed in Elastic.
