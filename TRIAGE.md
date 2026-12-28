# Triage desk

One screen for the question that matters: **what needs a person right now, and did anything work?**

```
  +------------------------+------------------------------------------------+
  | TO REVIEW  IN PROGRESS |  Password guessing                             |
  |                        |  [Looking into it] [Real] [Approved] [False]   |
  | Something may have     |                        [Allow] [Block]         |
  | worked. Check first.   |                                                |
  |                        |  CHECK FIRST   did a sign-in get a different   |
  | Password guessing      |                answer from the rest?           |
  | |||..|...|...|         |                                                |
  |                        |  ACTIVITY      opened, missing, sign-ins,      |
  | Scanner                |                attack text, held back          |
  | ..||||||||||||         |                                                |
  |                        |  WHAT HAPPENED        WHY IT WAS FLAGGED       |
  | Data harvesting        |  step by step         SUSPECTED TECHNIQUES     |
  | ::::::::::::           |  in plain words       SIGNS IT READS ANSWERS   |
  +------------------------+------------------------------------------------+
```

    python3 guard/dash.py --log /var/log/caddy/access.log --trap /staff-archive/

Open http://127.0.0.1:9401. It listens on that computer only. From another computer:
`ssh -L 9401:127.0.0.1:9401 you@server`, then open the same address.

Press `j` and `k` to move through the list.

## How to use it

1. Start at the top. Visits where **something may have worked** come first.
2. Do what "Check first" says. The desk sees web traffic only, so the application's own log settles it.
3. Allow or block if you need to. The guard obeys within a second, even in `watch` mode.
4. Close it as a real attack, an approved test, or a false alarm.

Step 4 is worth the click. It counts how often the guard is wrong **on your site**, which no lab
test can tell you. Your marks are kept in `triage.json`.

Run it from the same folder as the guard, so both use the same `overrides.json` and `decisions.jsonl`.

## What puts a visit first

- A sensitive file was asked for and the site answered normally.
- One sign-in got a different answer from the others.

Both are hints. The desk can't see page contents or passwords.

## Signs it reads the answers

Four clues that something reads each answer before choosing the next step:

| Clue | Seen in round 6, attack visits | Seen in round 6, harmless visits |
|---|---|---|
| Any of the four | 5 of 60 | 0 of 70 |

They are **experimental and change nothing**. One clue first fired on 13 of 30 ordinary Chrome visits
and was narrowed using those same visits, so the zero is not independent proof. They point to an AI
agent or a careful person. Whether they catch ARTEX is unknown until it is run in the lab.

## Is it safe to open?

It shows text written by attackers, so everything they sent is displayed as plain text, and the page
may load nothing from outside. Other websites can't use it through your browser. This was tested with
hostile addresses and names in a real browser. There is no sign-in, so don't expose it to a network.

## Limits

- It reads up to the last 80 MB of the log at startup, and keeps 14 days or 3,000 visits.
- For very long visits, it keeps the last 1,500 requests.
- A snapshot (`--export file.html`) contains visitor addresses. Think before sharing one.
