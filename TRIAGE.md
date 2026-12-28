# Triage desk

One screen for the question that matters: **what needs a person right now, and did anything work?**

```
  OVERVIEW                              ONE VISIT
  +--------------------------------+    +--------------------------------+
  | 11 visits need a look          |    | Password guessing              |
  |                                |    | Tried to sign in 16 times      |
  |        |       |  |            |    |                                |
  |  |     |    |  |  |            |    | Check first                    |
  | -+-----+----+--+--+-- time     | -> | What was it?                   |
  |                                |    |  [Real] [False alarm] [Test]   |
  | Group by: Type | MITRE tactic  |    | What happened, step by step    |
  |  Scanner 4   Snooping 3  ...   |    |                                |
  |                                |    | > Block, allow or save         |
  | Latest visits                  |    | > Check its reputation         |
  |  ...                           |    | > Notes, technical details     |
  +--------------------------------+    +--------------------------------+
```

    python3 guard/dash.py --log /var/log/caddy/access.log --trap /staff-archive/

Open http://127.0.0.1:9401. It listens on that computer only. From another computer:
`ssh -L 9401:127.0.0.1:9401 you@server`, then open the same address.

Click a bar to see that stretch of time, then a visit to open it. **Group by** switches between plain
types and suspected MITRE tactics; pick one to see the techniques under it. One visit can show several,
so those counts can add up to more than the total. Left and right arrows move between bars, and Escape
goes back.

## How to use it

1. If a yellow line says **something may have worked**, start there.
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

## "This may be a false alarm"

The desk says so when it has a reason, and gives the reason:

- Ordinary visitors use the same address. A chatbot at `/api/chat` is the classic case.
- The attack-shaped text is only in addresses Anubis uses for its own check.
- Most requests go to one address that ordinary visitors also load, like a page refreshing itself.
- The visitor loaded the site as a real browser does, and nothing was refused.

A visit that asked for a secret file or a trap page gets none of the first or last notes, even if
every answer was 200. Challenge pages answer 200 to everything.

These are notes. They never hide a visit or change the guard's response.

**Treat as normal here** settles it for good. It adds the address to `site.json`, which the guard
reads too, so it takes effect there within a second. Attack text and refused requests at that address
still count. Addresses that usually hold secrets can't be added. See `site.example.json`.

## Same steps from elsewhere

Flagged visits are linked when they opened the same six addresses in the same order, and at least
three of those are addresses ordinary visitors don't use. It means the same tool, and maybe the same
person. Two people running one popular scanner will also match.

Matching browser names and headers was tried on a real site and dropped: it linked 64% of flagged
visits but also 70% of ordinary ones.

## Checking an address's reputation (optional)

Open a flagged visit and choose **Check its reputation**. Nothing is looked up until you click, and
only flagged visits from public addresses can be checked.

| Source | What it tells you | What leaves your computer |
|---|---|---|
| Spamhaus DROP | The network is run or hijacked by criminals | Nothing: the list is downloaded, at most daily |
| Tor exit list | Many people share this address | Nothing: same |
| AbuseIPDB, if you add a key | Reports from other site owners | That one address |

For AbuseIPDB, make a free account, then put the key in a file next to where you start the desk:

    printf %s 'YOUR_KEY' > abuseipdb.secret && chmod 600 abuseipdb.secret

**It never changes what gets flagged, blocked or counted in the results.** A record isn't proof:
VPNs, phone networks and offices share addresses, and addresses change hands. No record isn't safe
either, because a freshly rented server has no history. Use it to decide what to look at first.

DROP data is (c) The Spamhaus Project, https://www.spamhaus.org/drop/

## Saving evidence

**Save evidence** copies the visit's original log lines into `evidence/`, exactly as written. To save
every flagged visit, for example once a day:

    python3 guard/evidence.py --log access.log
    python3 guard/evidence.py --verify
    python3 guard/evidence.py --forget-days 180

Each file has a SHA-256, and each entry in the list includes the one before it, so a changed, missing
or reordered file shows up. Someone who can edit the folder could rebuild the whole list, so keep the
last checksum somewhere else too. The files hold visitor addresses: keep them private, and delete
them when you no longer need them.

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
may load nothing from outside. A reputation check is made by the desk itself, only when you click. Other websites can't use it through your browser. This was tested with
hostile addresses and names in a real browser. There is no sign-in, so don't expose it to a network.

## Limits

- It reads up to the last 150 MB of the log at startup, and keeps 90 days or 10,000 visits.
- For very long visits, it keeps the last 1,500 requests.
- A snapshot (`--export file.html`) contains visitor addresses. Think before sharing one.
