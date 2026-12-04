# Simulations

A simulation replays a recorded attack into your SIEM as if it were happening now, in a Kibana space made for it, with detection rules that watch it. The people you choose investigate it in Kibana and answer questions about it in TIDE. It is a way to train your analysts on a real attack, and to see which rules catch it, without touching your own data or rules.

TIDE comes with three attacks to investigate. Two are from Splunk's Boss of the SOC v1 (public domain): the defacement of a company's website (18 questions) and Cerber ransomware spreading from a desktop to a file share (14 questions). The third, *Operation Tinsel Breach*, is made up for TIDE: a phishing email at a gift logistics company leads to its Naughty-or-Nice database being changed and its history deleted (10 questions).

## Who runs them

A simulation is started and ended by a **Sim Admin**: a role beside Admin, Analyst and Engineer that a super admin gives someone on a client, in the client's **Assigned users**. Admins can run simulations too. Analysts and engineers can't, unless an admin changes the client's **Role Templates**. Anyone the Sim Admin chooses can play one.

## The Simulations page

**Simulations** in the sidebar has three tabs:

- **Run** starts simulations and lists the client's, newest first. Choose a row to open it below the list.
- **Dashboard** shows how a simulation's players are doing: each player's score over time, the **Board**, how each question went, by its number with its words on hover (how many solved it, who first, the hints taken and the wrong answers), and how many alerts each rule raised. It updates itself while the simulation runs.
- **Answers** shows each of a simulation's scenarios with its story, as its players read it, then its questions, each with its answer (in blue), the searches that find it in that simulation's data (each in a box named for its language, KQL, ES|QL or EQL, and coloured as a rule's query is), and what its rules do with that step. Players never see the notes on the rules.
  - **Save in Kibana** saves a question's KQL and ES|QL searches in the simulation's space, named after the question, so they open in Discover on the simulation's data and its time so far. Saving them again replaces them, and cleaning the simulation up deletes them with its space. Discover can't save an EQL search; copy it into the Correlation tab of a Timeline in Kibana instead.

**Dashboard** and **Answers** open on the simulation that is running, or the latest; **Simulation** above them picks another. A simulation you start shows there straight away. Their sections, each question on **Answers**, and each scenario where a simulation has several, fold by their heading, and stay as you left them.

### Start a simulation

Under **Start a simulation**:

1. **SIEM**: which Elastic SIEM to make the simulation's space on. Any Elastic SIEM set up in TIDE with its Elasticsearch URL, its Kibana URL and an API key can be chosen (see [What its API key needs](#what-its-api-key-needs)); the client doesn't need to be linked to it, as the simulation's space becomes one of the client's destinations (once a scenario makes its rules or is set up in TIDE).
2. **Index prefix**: how the simulation's logs are named on the SIEM, `simlogs` unless you change it. Its logs go to data streams such as `simlogs-iis.access-sim1a2b3c4d`, and its rules, index template and data view use those names alone. Your own rules mostly search `logs-*`, so they don't see the simulation's events and raise no alerts in your other spaces. Use lower-case letters, digits and `_`, and avoid a prefix starting with `logs`, which those rules would see.
3. **Space name**: the name of the simulation's Kibana space, as your players see it in Kibana. Left empty, it is *Simulation:* and its scenario's name. Its id, in the space's links, is `sim-` and the simulation's id either way.
4. **Namespace**: the end of the simulation's data stream names, `sim` and the simulation's id unless you change it: with `exercise1`, its logs go to `simlogs-iis.access-exercise1`. Use lower-case letters, digits and `_`. Cleaning the simulation up deletes its data streams and template there, so TIDE won't start it under a namespace your SIEM already has data in, or that another simulation's logs still use.
5. **Scenario**: the attack to start with. You can add more once it runs (see [Adding scenarios](#adding-scenarios)).
6. **What to do** with it, all ticked to begin with:
   - **Replay its logs** into the simulation's space;
   - **Make its rules in the simulation's space**, the detection rules that watch for it;
   - **Set it up in TIDE**: its baseline, systems and threat actor, as below;
   - **Show its questions to the players**.
7. **Noise**: how much ordinary traffic the attack hides in. *Quiet* is the attack window alone; *Normal* adds the routine events of the same minutes; *Busy* also adds the half hour either side, and the same network's traffic from earlier that day, so the attack is harder to find.
8. **Speed**: how many times faster than it happened. At 10, an hour of the attack takes six minutes; at 0 it goes as fast as your SIEM takes it.
9. **Players**: the client's users who answer its questions. You can start with none and add them while it runs (see [Adding players](#adding-players)).
10. **Start simulation**.

TIDE makes a Kibana space for the simulation on the SIEM, with a data view on its own logs. Then it does what you ticked: it makes the scenario's detection rules, which search only the simulation's own logs, sets the scenario up in the client, and replays the attack into the space once its rules are there to see it. Your players see the space with the Kibana access they already have, so give them access to every space, or add the simulation's space to their Kibana roles.

### What it sets up in the client

Until it is cleaned up, the simulation is part of the client like anything else:

- Once a scenario makes its rules or is set up in TIDE, the simulation's space is one of the client's destinations, named *Simulation* and its id, and its rules are synced in, so they show in **Rule Health**, **Rule Monitoring** and the dashboards. A simulation whose scenarios only replay their logs adds nothing to the client.
- Each scenario's attack is a baseline, such as *Web defacement: Po1s0n1vy*, and the systems it hit are systems, such as *imreallynotbatman.com*, with their devices. Their names end with the simulation's id.
- Each system has the baseline applied and counts the simulation's destination as its coverage. Each of the scenario's rules is mapped to the technique it is there to catch, and a step nothing catches is recorded as a known gap. A system's **Covered** and **Effective** figures then show how much of the attack the rules catch. As on any SIEM, a rule that is disabled doesn't count, and one that **Rule Monitoring** finds can't work isn't effective.
- Elastic's rules are copies under rule ids of their own, as **Deploy** makes them, so Elastic's own rules can still be installed in the space.
- Where a scenario names its attacker, as the TIDE demo does, the attacker is a threat actor on **Threat Landscape**, marked SIM, with the attack's techniques. A threat sync leaves it there, and Clean up removes it.

Everything it adds counts in the client's figures, so keep a client for exercises and run simulations there. The simulation lists what it set up under **In TIDE**, with any problem it met.

### Following it

An open simulation shows what it is doing (setting up, replaying while any of its logs are, playing otherwise), how many events it has sent, and keeps itself up to date. **Open its space in Kibana** goes straight to its alerts. Below are:

- **Scenarios**: each scenario, what it has (its rules, its baseline and systems in TIDE, its questions), and its logs: how far a replay has got, what a queued one waits for, or what its last replay did. **Stop** stops a replay (what it sent stays); **Cancel** takes a queued one out of the queue.
- **Activity**: what has happened, newest first: who added each scenario and player, each replay and how it went, and any problem.
- What it set up **In TIDE**, the **Board**, and the **Rules** and how many alerts each raised.

One simulation at a time can set up, replay or clean up on a SIEM. If TIDE restarts during one, it shows as *Interrupted*: end it (or clean it up) again.

### Adding players

While a simulation sets up, replays or plays, **Add players** lists the client's users who aren't playing it yet. Tick the ones to add and choose **Add players**: they can answer its questions from then on, as the players chosen at the start can, and **Simulation** appears in their sidebar. Someone who joins late starts on 0 points.

Someone who isn't on the client isn't listed. **Add them to this client first**, under the list, opens the client's **Users**, where an admin adds them. **Add users** there takes several people at once (see [Create users, and add several at once](CLIENTS.md#create-users-and-add-several-at-once)); then come back to **Add players** and tick them.

### Adding scenarios

Once the simulation has set up its first scenario, **Add scenario** adds another, into the same space for the same players. Choose the scenario and tick what to do with it, as when you started it: you might replay a second attack's logs alone, with no rules and nothing in TIDE, to make the first one harder to find. While logs are replaying, **When** says whether its replay starts **Now**, alongside them, or **After** them. Its replay waits for its rules either way, so they see it.

Something you didn't tick can be done later from its row's ⋮: **Make its rules** (mapped onto its systems if it is set up in TIDE), **Set it up in TIDE** or **Show its questions**. Two scenarios that share a rule have it once, in the space, counting for both.

### Replaying a scenario again

**Replay again…** on a scenario's row sends its logs again, stamped with the time they are sent, at the noise level and speed you choose, now or after the replays under way. Detection rules only look a few minutes back, so a rule made or fixed after the first replay never saw the attack: replaying it shows whether it catches it now. The players can go on answering meanwhile. Kibana keeps every replay, and the field `botes.replay.run_id` tells them apart. Once it is done, the simulation's rules are synced again.

### Ending it, and cleaning up

**End simulation** stops its replays and cancels those queued, stops the players answering (their **Simulation** goes), and counts each rule's alerts. Everything else stays: its space with its rules, logs and alerts on the SIEM, and what it set up in the client, so you can go through it with the players afterwards.

**Clean up**, once it has ended, asks what to remove, all of it ticked to begin with:

- **In TIDE**: what it set up in the client (its destination and the rules synced from it, its baselines, systems and threat actors);
- **Its space on the SIEM**: its rules, data view, saved searches and alerts;
- **Its logs on the SIEM** and their template. They also delete themselves after seven days, in case a simulation is never cleaned up.

You can clean up TIDE and keep the space and logs on the SIEM, for the players to go back to in Kibana, or the other way round. Deleting the space removes its destination from TIDE too, with the rules synced from it, as a destination can't outlive its space; its baselines and systems stay until you clean up TIDE. The simulation then says what was removed and what was kept, and **Clean up the rest** removes what is left. If something can't be removed, it says why and **Clean up again** tries once more.

The results (the board, the answers given, the rules and their alerts) stay in TIDE until you **Clear results**, once all of it is cleaned up.

## The TIDE demo

*TIDE demo: rogue root certificate* is a scenario for showing TIDE to others rather than for training, so it has no questions. A banking trojan, opened from an invoice on a finance desktop, adds its own root certificate and points the browser at its proxy, hidden in the routine traffic of the same morning. Its system, *Finance workstations*, starts as many do:

- one rule that works, and one that raises far too many alerts on routine PowerShell;
- a rule someone left disabled, with a space after its name;
- rules that look fine in Kibana but can't work: one searches a field the data doesn't have, another data the SIEM never receives, with gaps between its runs;
- a technique done two ways with a rule for only one, recorded as a known gap, so it is partly covered;
- two techniques with no rule at all;
- the interception itself, which nothing can see, recorded as a known gap with its reason and a review date.

Start it before your audience arrives, with **Noise** *Normal*, **Speed** 10 and no players, as it has no questions: setting up and the first replay take a few minutes. Begin on **Threat Landscape** with its attacker, *Banking trojan crew*: its techniques are the attack's, and it counts most of them as covered because a rule is tagged with each. Then show what TIDE finds that Kibana doesn't, in **Rule Monitoring**, **Rule Tuning** and the system's **Covered** and **Effective** figures. Fix each rule in its window, and for each technique without a rule, **Deploy** one of Elastic's rules or **Convert** a Sigma rule from the technique's window, then map it. **Replay again…** on its row in **Scenarios** sends the attack again: every fixed rule fires on it, and the system shows 7 of its 8 techniques covered and effective, with the interception still a known gap on record.

## The air-gap demo

*TIDE demo: USB, insider and rogue device* is a second demo, with no questions and no routine traffic: only the attack's events. On an air-gapped design network, a contractor's USB stick runs a DLL, a Raspberry Pi behind a printer answers DHCP and collects a service account's password, and the drawings leave on the same stick. Its system, *Engineering enclave*, starts with:

- three rules that work;
- a rule someone left disabled, and one written for data the network hasn't (Elastic Defend's), so its index pattern matches nothing;
- a known gap whose reason the data shows is no longer true ("USB storage is blocked by Group Policy");
- steps with no rule at all, one of them, the rogue device, with no rule in Elastic's or Sigma's library that runs on this stack.

Fix the two rules (the second with **Use the default index**), **Deploy** or **Convert** a rule from the libraries for the steps without one, and for the rogue device add a hunt under **Coverage** and make a rule from it with **Create rule**. **Replay again…** on its row sends the attack again, and every fixed rule fires on it: the system ends with all 9 techniques covered and effective. The presenter's script is `sim/scenarios/airgap/DEMO_SCRIPT.md`.

## Playing a simulation

**Simulation** appears in the sidebar as soon as a simulation you are a player in starts, and goes when it ends. While it sets up you can read the questions; answers open when the replay starts. It has two tabs: **Questions** has **Open the space in Kibana** beside the simulation's name, then each scenario's story and its questions, each of which folds by its text and stays as you left it (where there are several scenarios, each folds by its name too); **Dashboard** shows each player's score over time, the **Board**, and how many players have solved each question.

When the Sim Admin adds a scenario with its questions while you play, they appear at the end of **Questions** within a few seconds, marked new; anything you are typing stays as it is.

- Type your answer and choose **Answer**. Answers aren't case-sensitive, and quotes and extra spaces don't matter. Wait a moment between answers.
- **Hint** shows one of the question's hints, and costs a quarter of its points, whether you answer it or not.
- Once you have answered a question, **How to find it** shows the searches that find the answer, ready to paste into Kibana's Discover.
- The **Board** ranks the players by their points, less the hints they took.

## What its API key needs

A simulation uses the SIEM's own API key (the one set up with it in **Integrations**). On top of what TIDE needs for its rules, it needs:

- in Elasticsearch: `manage_index_templates`, and on `simlogs-*`: `create_index`, `auto_configure`, `write`, `read`, `view_index_metadata` and `delete_index`. With another **Index prefix**, the same on `<prefix>-*`; a simulation started before the prefix could be chosen has its logs on `logs-*-sim*`, which its clean-up still needs `view_index_metadata` and `delete_index` on;
- in Kibana: to manage spaces, and to create data views and detection rules in them.

A simulation that can't do one of these stops and says what it couldn't do; ending it and cleaning it up removes only what it had made.
