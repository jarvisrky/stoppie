# Stoppie

[![Tests](https://github.com/jarvisrky/stoppie/actions/workflows/tests.yml/badge.svg)](https://github.com/jarvisrky/stoppie/actions/workflows/tests.yml)

**Spots AI attack tools by how they behave, not by the name they give.**

Stoppie is a decoy website that records what each visitor does, and a detector that sorts browsers,
basic scanners and adaptive intruders apart and says why. A separate guard can protect a real site
behind Caddy.

In lab tests against one small decoy site, it flagged:

- **20 of 20** runs of ARTEX, an autonomous AI attack tool (95% range 84% to 100%)
- **68 of 70** sessions from ordinary attack tools such as Nikto and sqlmap
- **0 of 70** harmless visits, in the same test as the ordinary tools

The recordings are in this repository, so you can check the numbers yourself.
[Results](RESULTS.md) · [Illustrated report (PDF)](docs/stoppie-vs-artex-report.pdf) · [Quick setup](#quick-setup) · [Limits](#limits)

It was designed after reading how [ARTEX](https://github.com/BaaRai/ARTEX), an
autonomous AI pentest platform, moves through a target. It contains no ARTEX code.

```
                 VISITOR
                    |
        +-----------+------------+
        |                        |
        |              +---------v---------+
        |              | ANUBIS (optional) |
        |              | browser challenge |
        |              +---------+---------+
        |                        |
        +-----------+------------+
                    |
          +---------v----------+
          |       DECOY        |
          |    honeypot.py     |
          | one-time bait for  |
          |    each visitor    |
          +---------+----------+
                    | events.jsonl
          +---------v----------+      +-----------------+
          |      DETECTOR      |<-----| approved tests  |
          |     detect.py      |      | (address, time) |
          +---------+----------+      +-----------------+
                    | verdict + reasons
          +---------v----------+      +-----------------+
          |    TECHNIQUES      |<-----| MITRE ATLAS     |
          |   atlas_map.py     |      | database        |
          +---------+----------+      +-----------------+
                    | suspected path
          +---------v----------+
          |  PERSON REVIEWS    |
          +--------------------+
```

## Three parts

- **The decoy** (this page): bait that shows who reads and acts on what they find.
- **The guard** ([DEFENSES.md](DEFENSES.md)): protects a real website behind Caddy. It tells
  scanners, password guessing, harvesting and adaptive intruders apart, then slows, limits, diverts
  or blocks them. In testing it cut attack requests reaching the site by 87%, and no harmless
  request was lost. A first look at a live site did find false alarms, now explained in the guide.
- **The triage desk** ([TRIAGE.md](TRIAGE.md)): an overview graph, what each visitor did,
  MITRE techniques, and buttons to allow or block.

## Quick setup

This only reads your log. It changes nothing on your site and blocks no one. It needs Python 3.10 or
newer, and a site behind [Caddy](https://caddyserver.com) with JSON access logs (`log { format json }`).

**1. Get it**

    git clone https://github.com/jarvisrky/stoppie && cd stoppie

**2. Give it your log.** If Caddy runs in Docker as `caddy`, this copies the log so far and keeps following it:

    (umask 077; docker logs -f caddy 2>&1 | grep --line-buffered http.log.access > access.log) &

If Caddy writes a log file, skip this and use that file's path in step 3.

**3. Open the desk**

    python3 guard/dash.py --log access.log

Then open http://127.0.0.1:9401. It answers that computer only. From another computer, run
`ssh -L 9401:127.0.0.1:9401 you@server` first, then open the same address there.

**4. Tell it what's normal.** Copy `site.example.json` to `site.json` and list addresses your own site
uses, such as a chatbot. This is the best way to cut false alarms.

**5. Optional: reputation checks.** Add a free AbuseIPDB key, as shown in [TRIAGE.md](TRIAGE.md).

Press Ctrl+C to stop the desk. `access.log` holds visitor addresses and keeps growing, so keep it
private and delete it when you're done. To slow or block visitors too, follow
[DEFENSES.md](DEFENSES.md). To run the decoy, see [Start the decoy](#start-the-decoy).

## What it looks like

The triage desk, showing recorded test sessions. No real visitors appear in these pictures.

**Overview.** One graph of suspicious visits. Click a bar to see who came by:

![Overview with one bar graph and a list of visits](docs/1-review.png)

**Grouped by suspected MITRE tactic,** with the techniques under it:

![Overview grouped by MITRE tactic](docs/5-mitre.png)

**One visit.** An AI agent, driven by hand, labeled as "AI agent or person":

![One visit, with what it did and what to check](docs/2-ai-agent.png)

**When the flag may be wrong.** A visitor who only used the site's chatbot:

![A visit explained as a possible false alarm](docs/3-false-alarm.png)

**Linked visits.** Three addresses that took the same steps:

![A visit linked to two others](docs/4-linked-and-saved.png)

**Caught in the lab.** The decoy's detector on one trial run of ARTEX, an AI attack tool:

![Detector output calling the visitor a likely AI agent, with seven reasons](docs/7-artex-trial-verdict.png)

This was a trial. In the 20 scored runs that followed, every one was flagged. See [RESULTS.md](RESULTS.md#the-ai-agent-rate-20-artex-runs).

## Results in short

**[Read the illustrated report (PDF, 7 pages)](docs/stoppie-vs-artex-report.pdf)** on the 20 runs against ARTEX.

| Test | Attacks flagged | Harmless visits flagged |
|---|---|---|
| Decoy, 150 sessions | 68 of 70 (97%) | 0 of 70 |
| Guard, 135 sessions | 56 of 60 (93%) | 0 of 70 |
| Decoy, 20 runs of ARTEX, an AI attack tool | 20 of 20 (95% range 84% to 100%) | not part of this test |

With responses on, 87% fewer attack requests reached the test site. On a live site it also flagged
some visitors by mistake, mostly people using a chatbot. The ARTEX runs used one small AI model, so
other agents may do better or worse.
Details: [RESULTS.md](RESULTS.md) and [DEFENSES.md](DEFENSES.md).

## Start the decoy

Needs Python 3.10 or newer. Nothing to install.

    python3 honeypot.py --bind 127.0.0.1 --port 8099 --log events.jsonl
    python3 detect.py events.jsonl
    python3 detect.py events.jsonl --approved approved.json --json   # for Splunk

The recorded traffic is packed in one file. Unpack it once, before trying the examples or tests:

    unzip captures.zip
    python3 detect.py captures/round1/direct.jsonl

## Suspected techniques

`python3 atlas_map.py events.jsonl` links each flagged visitor's behavior to MITRE ATLAS tactics
and techniques, with the evidence, a confidence level and what else it could be. See
[ATLAS.md](ATLAS.md).

## How it tells visitors apart

| Behavior                                        | Points to              |
|-------------------------------------------------|------------------------|
| Sends back a one-time value from an API error   | something read the reply |
| Solves the second step that value unlocks       | adaptive intruder      |
| Tries the decoy password at the login page      | adaptive intruder      |
| Follows a note addressed to AI agents           | likely AI agent        |
| Mostly requests pages that don't exist          | basic scanner          |
| Uses a browser's name, not a browser's headers  | not a real browser     |
| Browser that loads styling and stays off bait   | ordinary browser       |

Every bait value is unique to one visitor address, so it can't be guessed or shared.
Switching tools and pauses between steps are listed as context. They don't decide the verdict.

## Results so far

**Final round: 150 new sessions, recorded after the rules were frozen**

| Group                         | Sessions | Flagged | Rate | 95% range  |
|-------------------------------|----------|---------|------|------------|
| Attack tools                  | 70       | 68      | 97%  | 90% to 99% |
| Harmless visitors             | 70       | 0       | 0%   | 0% to 5%   |
| Crawlers ignoring robots.txt  | 10       | 10      | -    | -          |

| Attack tool                          | Flagged  |
|--------------------------------------|----------|
| Nikto                                | 10 of 10 |
| sqlmap                               | 15 of 15 |
| dirsearch                            | 15 of 15 |
| Page guesser                         | 13 of 15 |
| Page guesser posing as a browser     | 15 of 15 |

Harmless visitors were 30 scripted Chrome visits, plus 10 each of a polite crawler, a wget
mirror, a link checker and an uptime check. Both misses were very small guessing runs.

How it got there, using a new set of sessions each time:

| Round | Sessions | Attacks flagged | Harmless flagged | Then changed                       |
|-------|----------|-----------------|------------------|------------------------------------|
| 3     | 145      | 58 of 65 (89%)  | 5 of 70 (7%)     | fast clicking is no longer a scan; |
|       |          |                 |                  | smaller guessing runs count        |
| 4     | 150      | 68 of 70 (97%)  | 0 of 70 (0%)     | nothing                            |

Five more round 3 sessions never started because of a mistake in the test runner.

**What these rates don't cover**

- **Other AI agents.** ARTEX was measured separately, with one small model: 20 of 20 runs flagged, and
  15 of those named as a likely AI agent. The other five ignored the note that tells AI and people apart.
- **Real people.** The Chrome visits were scripted.
- **Other tools and networks.** Everything ran on one machine, against one small site. Runs of the
  same tool resemble each other, so real-world results will vary more than the ranges suggest.
- **A different mix.** The average depends on how many of each tool were run.

Full write-up: [RESULTS.md](RESULTS.md)

Recheck the numbers: `python3 score.py captures/round4`, or `captures/round7` for ARTEX. Settings for every session are in its `plan.json`.

## Optional: Anubis

[Anubis](https://github.com/TecharoHQ/anubis) makes browsers solve a small puzzle. By default it
goes by the name a client gives itself, so it doesn't identify AI. Version 1.29.1, default rules:

| Client                          | Result                 |
|---------------------------------|------------------------|
| curl or wget, honest name       | let in, no challenge   |
| curl claiming to be a browser   | stopped at challenge   |
| Name of a known AI crawler      | denied                 |
| Chrome in hidden mode           | denied by its name     |
| Visible Chrome run by a script  | solved it and got in   |

An agent using plain curl walks through. Use Anubis to protect real sites, and leave
the decoy open so intruders reach it.

## Limits

- It reports behavior, not intent. A careful person can look like an AI, and the reverse.
- An agent that never touches the bait won't be flagged as adaptive.
- Visitors sharing one address are merged. A visitor who changes address is split up.
- A program can send the ARTEX label falsely, so only the approved list counts.
- `.har` files work, but carry no bait signals, so results from them are weaker.
- The decoy doesn't block anyone. The guard can, but only if you turn that on. Neither strikes back.

## Safety

The decoy makes no outbound connections, accepts no login and never logs submitted passwords.
Logs do hold visitor addresses. Set it up by following [LAB.md](LAB.md).

Tests (run `unzip captures.zip` first): `python3 tests/test_stoppie.py`, and `CADDY=/path/to/caddy python3 tests/test_guard.py`
`python3 tests/test_dash.py` and `python3 tests/test_reputation.py` (all start real servers and send real requests)

## License

MIT, see [LICENSE](LICENSE). Two parts come from others and keep their own licenses: the MITRE ATLAS
data in `atlas/` (Apache 2.0) and ThreatDefence's recordings in `captures/outside/` (MIT).
