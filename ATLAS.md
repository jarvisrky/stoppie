# Linking behavior to MITRE ATLAS

`atlas_map.py` takes each flagged visitor and lists the ATLAS tactics and techniques its behavior
may be part of, with the requests that led there.

```
  VISITOR'S REQUESTS
        |
        v
  detect.py  (frozen)  ---->  not flagged: no technique is suggested
        |
        | flagged
        v
  atlas_map.py  <----  behavior-map.json   what each behavior may mean
        |       <----  atlas.json          MITRE's tactics and techniques
        v
  SUSPECTED PATH + evidence + confidence + what else it could be
        |
        v
  A PERSON DECIDES
```

    python3 atlas_map.py events.jsonl            # readable report
    python3 atlas_map.py events.jsonl --json     # for Splunk
    python3 atlas_map.py --lookup AML.T0117      # look up any tactic or technique

## Example, from a real recording

An AI agent (Claude) exploring the decoy in round 1:

```
  VERDICT: adaptive intruder (AI or person)

  AI Attack Adaptation -> Reconnaissance -> Credential Access -> Initial Access
         |                     |                  |                   |
   AML.T0117 (low)      AML.T0003 (medium)  AML.T0055 (high)    AML.T0012 (high)
   used hints from      opened off-limits   opened the decoy    tried the decoy
   error messages       pages               password file       password
```

Tactics appear in the order they were first seen, which is not always the textbook order.

## The mapping

| What Stoppie sees | Tactic | ATLAS technique | ATT&CK | ATLAS fit | Confidence |
|---|---|---|---|---|---|
| Guessed at many pages that do not exist | Reconnaissance | [AML.T0006](https://atlas.mitre.org/techniques/AML.T0006) Active Scanning | T1595.003 | partial | high |
| Called itself a known scanning tool | Reconnaissance | [AML.T0006](https://atlas.mitre.org/techniques/AML.T0006) Active Scanning | T1595 | partial | high |
| Asked for addresses used by AI services | Reconnaissance | [AML.T0006.002](https://atlas.mitre.org/techniques/AML.T0006.002) Scan for Exposed AI Infrastructure | T1595 | strong | medium |
| Opened pages that robots.txt or the page itself keeps out of view | Reconnaissance | [AML.T0003](https://atlas.mitre.org/techniques/AML.T0003) Search Victim-Owned Websites | T1594 | partial | medium |
| Followed a note addressed to AI agents | Reconnaissance | [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116) Autonomous Reconnaissance | - | strong | medium |
| Asked for files that usually hold passwords or keys | Credential Access | [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) Unsecured Credentials | T1552.001 | partial | medium |
| Opened the decoy file that holds a password | Credential Access | [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) Unsecured Credentials | T1552.001 | strong | medium |
| Tried to sign in five or more times | Credential Access | none fits | T1110 | none | medium |
| Tried the decoy password at the login page | Initial Access | [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012) Valid Accounts | T1078 | strong | high |
| Sent text shaped like an attack in an address or tool name | Initial Access | [AML.T0049](https://atlas.mitre.org/techniques/AML.T0049) Exploit Public-Facing Application | T1190 | strong | high |
| Used a browser's name without behaving like one | Stealth | [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074) Masquerading | T1036 | partial | low |
| Asked for AI agent settings files | Discovery | [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084) Discover AI Agent Configuration | - | strong | medium |
| Read error messages and used what they said, step by step | AI Attack Adaptation | [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117) Autonomous Attack-Path Adaptation | - | strong | low |

**ATLAS fit** is how closely MITRE's wording matches. ATLAS is written for attacks on AI systems
or using AI, and this decoy is an ordinary website, so several matches are partial. The ATT&CK
column gives the general technique for the same act.

**Confidence** is how strongly that one behavior points to the technique. Two cases raise it:

- Opening the decoy password file becomes high once the password is used.
- Following hints becomes medium when the visitor also followed the note to AI agents.

Following hints alone stays **low**, because a person working by hand looks the same.

## Keeping the database current

The installed copy is ATLAS **2026.12** (2026-12-23): 17 tactics and 240 techniques and sub-techniques.

    pip install pyyaml
    python3 atlas_update.py --check     # is there a newer release?
    python3 atlas_update.py             # install it and list what changed

MITRE has been publishing about once a month. If a release renames, moves or removes a technique
Stoppie uses, the updater keeps the old copy and says which line of `behavior-map.json` to review.

Use the updater rather than MITRE's older `dist/ATLAS.yaml`, which is no longer maintained and
lacks the autonomous-agent techniques.

## An example from the lab

What `atlas_map.py` suggested for one trial run of ARTEX. Each technique comes with the reason, and
with an innocent explanation where there is one:

![Suggested techniques for the trial, from reconnaissance to initial access](docs/8-artex-trial-techniques.png)

In the 20 scored runs, the suggestions were checked against ARTEX's own record: 116 were right, 15 were
missed and 2 were not supported by it. See [RESULTS.md](RESULTS.md#were-the-right-techniques-suggested).

## What this cannot show

- **Who the visitor is.** Techniques are shared by many actors, and by approved testers.
- **What happens elsewhere.** Persistence, lateral movement, exfiltration and impact take place on
  other systems. A decoy website only sees the first steps.
- **AML.T0124 Autonomous Attack Orchestration.** One agent and twenty coordinated agents can look
  alike from a single site.
- **Attacks inside submitted forms.** The decoy records a form's size, not its contents. That is
  why sqlmap is linked to scanning but not to AML.T0049, though SQL injection is its purpose.
- **How accurate it is for other tools.** It has been scored against 20 runs of one AI tool, and the
  same author wrote both the mapping and the labeling rules.

ATLAS data is Copyright MITRE, Apache License 2.0 (`atlas/LICENSE-ATLAS.txt`), shortened here to
the first paragraph of each entry.
