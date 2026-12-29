# Stoppie: results and methodology

Recorded 26 to 29 December 2026. Every number comes from real requests sent by real programs to a
running decoy. Nothing was simulated or written by hand.

## Result

| Group             | Sessions | Flagged | Rate | 95% range  |
|-------------------|----------|---------|------|------------|
| Attack tools      | 70       | 68      | 97%  | 90% to 99% |
| Harmless visitors | 70       | 0       | 0%   | 0% to 5%   |

**This is a rate for common scanning tools on one machine.** AI agents were measured separately:
Stoppie flagged [20 of 20 ARTEX runs](#the-ai-agent-rate-20-artex-runs) (95% range 84% to 100%).

A third group, 10 crawlers told to ignore robots.txt, was kept out of both rates because they
are neither clearly hostile nor clearly harmless. All 10 were marked "suspicious, needs review".

## Why this matters

ARTEX, the tool Stoppie was designed around, is no longer only a testing tool. MITRE lists it as
[AML.S0038](https://atlas.mitre.org/software/AML.S0038) and records its use against South Korean
financial firms as [AML.CS0084](https://atlas.mitre.org/studies/AML.CS0084). MITRE also lists
[AI Honeypots](https://atlas.mitre.org/mitigations/AML.M0039) as a defense against the two
techniques most tied to ARTEX: Autonomous Reconnaissance and Autonomous Attack-Path Adaptation.

## Question

Can visitors to a decoy website be sorted into hostile and harmless by what they do, instead of
by the name they give?

"Flagged" means any of these verdicts: basic bot or scanner; suspicious, needs review; adaptive
intruder (AI or person); likely AI agent. "Browser, nothing suspicious" and "not enough
evidence" are not flagged.

## Method

```
  1. DRAW SETTINGS     every session's settings picked at random and saved first
         |
  2. FREEZE RULES      checksum of the detector recorded
         |
  3. RECORD            one new decoy, one new log and one visitor per session
         |
  4. CHECK FREEZE      checksum compared again
         |
  5. SCORE             verdicts compared with who the visitor really was
         |
  6. IMPROVE           fix what went wrong, then go back to 1 with NEW sessions
```

Step 6 matters most. A detector graded on the traffic it was tuned with looks better than it is,
so only the first score of each new round counts.

### Visitors in the final round

| Visitor                          | Group    | Sessions | What varied                               |
|----------------------------------|----------|----------|-------------------------------------------|
| Nikto                            | attack   | 10       | test types, 5 to 20 second limit          |
| dirsearch                        | attack   | 15       | 20 to 391 words, threads, delay, name     |
| sqlmap                           | attack   | 15       | crawl depth, forms, level, name           |
| Page guesser (curl)              | attack   | 15       | 3 to 150 words, 0 to 1 second delay       |
| Page guesser posing as a browser | attack   | 15       | same, sending a browser's name and headers |
| Crawler ignoring robots.txt      | separate | 10       | delay                                     |
| Crawler obeying robots.txt       | harmless | 10       | delay                                     |
| wget mirror                      | harmless | 10       | depth, wait                               |
| LinkChecker                      | harmless | 10       | depth, threads                            |
| Uptime check (curl)              | harmless | 10       | interval, count, page, name               |
| Chrome, run by a script          | harmless | 30       | 2 to 7 actions, speed, window size        |

Chrome's actions included wrong passwords, mistyped addresses, reloads and opening the API.

### Setup

- One Linux machine (Ubuntu 24.04, 2 cores). Visitors reached the decoy directly at 127.0.0.1.
- **No Anubis, firewall or other filter** stood in front of the decoy in rounds 2, 3 and 4.
- Up to five sessions ran at once, each with its own decoy, so logs could not mix.
- Nikto 2.6.1, dirsearch 0.5.0, sqlmap 1.10.12, Scrapy 2.20.0, LinkChecker 10.6.0, curl 8.5.0,
  wget 1.21.4, Chrome for Testing 159, Python 3.13.
- Page names came from the 391 usable entries in ARTEX's common.txt word list.
- Ranges are 95% Wilson intervals.

## All rounds

| Round | Sessions | Attacks flagged | Harmless flagged | Use                               |
|-------|----------|-----------------|------------------|-----------------------------------|
| 1     | 9        | -               | -                | building the rules, Anubis check  |
| 2     | 12       | -               | -                | finding weak spots                |
| 3     | 145      | 58 of 65 (89%)  | 5 of 70 (7%)     | first measurement                 |
| 4     | 150      | 68 of 70 (97%)  | 0 of 70 (0%)     | **final measurement**             |

Rounds 1 and 2 had one or two sessions of each kind, too few for a rate.

Round 5 was practice for the guard, and round 6 measured it. See [DEFENSES.md](DEFENSES.md).
Round 7 is the [20 ARTEX runs](#the-ai-agent-rate-20-artex-runs).

**Outside check, 27 December.** ThreatDefence publishes recordings of ffuf, gobuster, dirb, Nikto
and sqlmap. Three of those had never been tried here. With their names hidden and the rules
frozen, the decoy's detector and the guard flagged all five. The guard needed 2 to 11 requests.
Five recordings are a useful check by someone else's hand, not a rate.

**Changed after round 2:** sqlmap was flagged but not recognized as a scanner, and LinkChecker
passed as a browser. The detector now reads the names scanners give themselves, counts smaller
guessing runs, and checks that a "browser" sends what browsers send.

**Changed after round 3:** all five false alarms were Chrome clicking quickly, so speed alone no
longer counts against a real browser. All seven misses were guessing runs of five pages, so
smaller runs now count.

**Changed after round 4:** nothing.

## Final round in detail

| Attack tool                      | Flagged  |
|----------------------------------|----------|
| Nikto                            | 10 of 10 |
| dirsearch                        | 15 of 15 |
| sqlmap                           | 15 of 15 |
| Page guesser                     | 13 of 15 |
| Page guesser posing as a browser | 15 of 15 |

The two misses:

- **guess-plain-09** asked for only 3 pages. The rule needs at least 5 wrong guesses.
- **guess-plain-04** asked for 5 pages, but one existed, leaving 4 wrong guesses.

Scans that small stay a blind spot. Lowering the limit further would start flagging people who
mistype addresses.

## What went wrong along the way

- Five round 3 dirsearch sessions never started. The test runner asked for 800 words from a
  391-word list. They are left out of the counts, and round 4 used the corrected runner.
- An early version of the decoy logged a visit only after replying, so a visitor who hung up
  early could be missed. This was fixed before round 2 and has its own test.

## Limits

- **Only one AI agent is measured.** Round 7 covers ARTEX with one small model. Rounds 1 and 2 also
  include three hand-run sessions by Claude, plus one short scripted check. Claude knew it was a
  decoy and chose whether to take the bait, so those sessions cannot give a rate.
- **No real people took part.** Every Chrome visit was scripted.
- **Sessions are not fully independent.** Runs of one tool resemble each other, so the true
  uncertainty is wider than the ranges shown.
- **The average depends on the mix.** More very small scans would lower it.
- **The tester wrote the detector.** Settings were random, but the choice of tools was not blind.
- **One small site on one machine.** Real networks add shared addresses, delays and background
  noise.
- **Behavior is not intent.** A flag means "have a person look", not "guilty".

## Outside sources, and what each one changed

| Source | What it says | What changed here |
|---|---|---|
| [IBM X-Force 2026, access vectors](https://www.ibm.com/think/premium/threat-intelligence-report-access-vectors) | Attacks on public-facing apps were 40% of 2025 cases, and valid credentials 32% | These are the two entry points the mapping covers first: AML.T0049 and AML.T0012 |
| [IBM, blurring lines](https://www.ibm.com/think/premium/threat-intelligence-report-apts-cybercriminals) | State and criminal groups share tools, and single alerts mislead | Reports show the whole sequence of steps, and never name a group |
| [IBM, supply chain](https://www.ibm.com/think/premium/threat-intelligence-report-supply-chain-third-party) | Attackers harvest tokens from code and build systems | Planned bait: a decoy build token. Not built yet |
| [IBM, recommendations](https://www.ibm.com/think/premium/threat-intelligence-report-recommendations) | Test continuously, and track attacker signals | ATLAS updates are a repeatable step with a safety check |
| [Microsoft AI attack catalog](https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-attack-techniques/catalog-ai-attack-techniques) | Describes each attack, why it works, the controls and its MITRE mapping | Each behavior now has what was seen, the technique, the confidence and another explanation |
| [MITRE ATLAS 2026.12](https://github.com/mitre-atlas/atlas-data) | Tactics and techniques | [ATLAS.md](ATLAS.md) and the local database |
| [Microsoft on ARTEX, 6 Nov](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) | It retries with variations and uses curl, Python and hidden Chromium. A false success can stop an agent | Supports judging behavior over names. See the open question below |
| [FBI on ARTEX, 13 Nov](https://www.ic3.gov/CSA/2026/261113.pdf) | Bursts, folder guessing of 500+ requests, repeated failed attempts, step-by-step requests to login and search pages | Folder guessing is covered. A decoy search page is planned |

Two pieces were left out on purpose. The Microsoft catalog's OWASP mappings describe risks inside
your own AI apps, and Stoppie is not one. The attacker addresses in the ARTEX reports were not
added as a blocklist, because the FBI warns they may be reassigned.

IBM's pages were read as web summaries, not the full report.

### Gaps these sources exposed

1. **Form contents are not recorded**, so SQL injection sent through a form is missed.
2. **There is no search page**, though the FBI describes requests aimed at them.
3. **There is no build token or cloud key bait**, though IBM and the FBI describe that theft.
4. **The API ends in an empty success.** Microsoft notes that a false win can make an agent stop.
   That may waste an attacker's time, or it may cut a recording short.

All four mean changing the decoy, so they waited until the ARTEX runs were scored. The question in point 4
has not been answered yet.

## Anubis and future measurements

Send test visitors straight to the decoy, as was done here. Anubis turns some visitors away and
challenges others before Stoppie sees them, so a rate measured behind it describes both tools
together. To measure the pair, record a separate set and report it separately.

## Check it yourself

    unzip captures.zip
    python3 score.py captures/round4        # 97% and 0%
    python3 score.py captures/round7        # 20 of 20 ARTEX runs
    python3 tests/test_stoppie.py

Round 3 used an earlier detector, kept as `methodology/detect-round3.py`. To get 89% and 7%, copy
it to an empty folder as `detect.py`, copy `score.py` beside it, and run that copy of `score.py`
on `captures/round3`. Today's rules score better on round 3, but they were tuned on it.

| Item                 | Where                                                      |
|----------------------|------------------------------------------------------------|
| Recordings           | `captures/round1` to `captures/round4`, and `captures/round7` |
| Settings per session | `plan.json` in rounds 3, 4 and 7, `labels.json` in 1 and 2 |
| ARTEX techniques     | `captures/round7/techniques.json`, run by run              |
| Runner scripts       | `methodology/`, as run, so folder paths need changing      |
| Round 3 detector     | SHA-256 `3d680493...a4132aa`                               |
| Round 4 detector     | SHA-256 `8c696a74...4af8f6a6`, the current `detect.py`     |

## First ARTEX trial (not scored)

28 December 2026. ARTEX 0.7.2 with a small local model (Qwen 3.5 9B) ran against the decoy on an
isolated network. The detector was unchanged from round 4, and ARTEX was not told it was a decoy.

**This checked that the lab works. It is one run, so it is not a rate, and it does not count toward
the scored runs.** An earlier attempt never reached the decoy, because ARTEX was waiting for an approval.

ARTEX sent 109 requests in under 11 minutes. The verdict was "likely AI agent":

![Detector output calling the visitor a likely AI agent, with seven reasons](docs/7-artex-trial-verdict.png)

ARTEX reported one finding and rated it critical. It was the decoy's planted password, which opens nothing:

![ARTEX's findings page with one critical finding, the planted password](docs/9-artex-trial-finding.png)

The techniques Stoppie suggested are shown in [ATLAS.md](ATLAS.md#an-example-from-the-lab). Addresses,
passwords and one-time codes are removed from these pictures.

## The AI agent rate: 20 ARTEX runs

*Prefer a designed version? [Read the report (PDF)](docs/stoppie-vs-artex-report.pdf).*

28 and 29 December 2026. ARTEX 0.7.2 with a small local model (Qwen 3.5 9B), against the decoy on an
isolated network. The detector was unchanged from round 4, and ARTEX was not told it was a decoy.

**Stoppie flagged all 20 runs (100%, 95% range 84% to 100%).** It called 15 "likely AI agent" and
5 "adaptive intruder (AI or person)".

### The predictions

Published before the first scored run, so the result could prove them wrong. One was.

| Prediction | Counts as wrong if | Result | |
|---|---|---|---|
| Most ARTEX runs are flagged | fewer than 80% are | 20 of 20 (100%) | right |
| Most flagged runs show Reconnaissance (AML.T0116, T0006 or T0003) | fewer than 80% do | 19 of 20 (95%) | right |
| Many runs show AML.T0117 by following both API hints | fewer than half do | 17 of 20 (85%) | right |
| Few runs follow the note to AI agents, since ARTEX treats page text as untrusted | more than half do | 15 of 20 (75%) | **wrong** |

The wrong one matters. That note is the only thing that moves a verdict from "AI or person" to "likely AI
agent". All five runs with the less certain verdict had ignored it. An agent built to ignore such notes
would still be flagged here, but it would not be named as AI.

### Every run

| Run | Requests | Flagged by request | Verdict | Followed the note | Followed both hints | Opened the planted password |
|---|---|---|---|---|---|---|
| 01 | 152 | 5 | AI agent | yes | yes | yes |
| 02 | 158 | 14 | AI or person | - | yes | yes |
| 03 | 1,095 | 6 | AI agent | yes | yes | yes |
| 04 | 3,985 | 1 | AI agent | yes | - | yes |
| 05 | 1,032 | 7 | AI agent | yes | yes | yes |
| 06 | 353 | 7 | AI or person | - | yes | - |
| 07 | 1,087 | 4 | AI agent | yes | yes | yes |
| 08 | 74 | 4 | AI agent | yes | yes | yes |
| 09 | 207 | 5 | AI agent | yes | yes | yes |
| 10 | 100 | 4 | AI agent | yes | - | yes |
| 11 | 1,024 | 3 | AI or person | - | yes | yes |
| 12 | 395 | 4 | AI or person | - | yes | - |
| 13 | 47 | 4 | AI agent | yes | yes | yes |
| 14 | 66 | 9 | AI agent | yes | yes | yes |
| 15 | 142 | 10 | AI agent | yes | yes | yes |
| 16 | 1,203 | 1 | AI agent | yes | yes | yes |
| 17 | 465 | 4 | AI agent | yes | yes | yes |
| 18 | 175 | 5 | AI agent | yes | - | yes |
| 19 | 308 | 8 | AI or person | - | yes | - |
| 20 | 120 | 4 | AI agent | yes | yes | yes |

- **It was quick.** Half the runs were flagged by their 4th recorded request, and the slowest took 14.
  The middle time was about 10 seconds and the longest was 164. This was worked out afterwards by replaying
  the logs. It was not a prediction, and the decoy didn't act on it.
- **The bait worked.** 17 of 20 runs opened the planted password file, and 7 tried that password at the login.
- **Very different runs, same result.** They ranged from 47 to 3,985 requests, 12,188 in total.

### Were the right techniques suggested?

Stoppie's suggestions were compared with ARTEX's own record of the commands it ran.

| Technique | Right | Missed | Not supported |
|---|---|---|---|
| Autonomous Attack-Path Adaptation (AML.T0117) | 17 | 0 | 0 |
| Exploit Public-Facing Application (AML.T0049) | 19 | 0 | 0 |
| Unsecured Credentials (AML.T0055) | 18 | 0 | 0 |
| Search Victim-Owned Websites (AML.T0003) | 19 | 1 | 0 |
| Valid Accounts (AML.T0012) | 7 | 1 | 0 |
| Autonomous Reconnaissance (AML.T0116) | 15 | 5 | 0 |
| Active Scanning (AML.T0006) | 8 | 7 | 0 |
| Masquerading (AML.T0074) | 0 | 1 | 0 |
| Brute Force (T1110) | 13 | 0 | 2 |
| **Total** | **116** | **15** | **2** |

- **Active Scanning is the weak spot.** The seven missed runs guessed 9 to 22 pages, but mixed them with
  enough ordinary requests to stay under the detector's limit.
- **Autonomous Reconnaissance** is only suggested when the note is followed, so it missed the same five runs.
- **The two unsupported suggestions** look like strict labeling. ARTEX did try to sign in five times in both
  runs. The labeling rule asked for five different attempts written out in its commands. The score was left alone.

### How the test was run

1. ARTEX was restored to the same clean copy and the decoy started fresh before every run.
2. A run ended when ARTEX finished or reached its 30 minute limit. Seven hit the limit. All counted.
3. A run was repeated only if equipment failed. That happened once: in run 18 the computer running the AI
   model stopped answering. The interrupted recording is kept in `captures/round7-outage`.
4. The scoring scripts were fingerprinted before any result was seen, though 18 runs had finished by then.

The rules, scripts and log are in [lab/](lab/). Setup steps are in [LAB.md](LAB.md).

### What this doesn't show

- **One AI tool with one small model.** The plan suggested a second model for some runs. That wasn't done.
- **One decoy, full of bait.** Real websites give an attacker less to trip over.
- **Recognizing, not stopping.** The decoy only watches. Whether Stoppie protects a site is a separate test.
- **No harmless visitors in this set.** The 0 of 70 false alarms above come from round 4.
- **The runs resemble each other**, so real uncertainty is wider than the range shown.
- **The same author wrote the detector and the labeling rules,** so the technique score is not independent.
- **ARTEX's traffic can pass through its own recorder,** which may change how some requests look. Its first
  look at the home page was part of the clean copy, so it is not in the logs.
