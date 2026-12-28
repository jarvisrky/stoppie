# Defenses beyond the decoy

The decoy only sees visitors who touch it. **Stoppie Guard** protects a real website: it watches
every visitor through Caddy, works out what kind of behavior it is seeing, and responds in steps.

```
                      VISITOR
                         |
              +----------v-----------+
              |        CADDY         |-------- access log -------+
              +----------+-----------+                           |
                         | "may this visitor pass?"              v
              +----------v---------------------------------------------+
              |                    STOPPIE GUARD                       |
              |  speed . variety . retries . pauses . traps . sign-ins |
              +--+----------+-----------+------------+------------+----+
                 |          |           |            |            |
               allow      slow        limit        divert       block
                 |       2 seconds   10 a minute  to the decoy  1 hour,
                 |          |           |            |          then longer
                 v          v           v            v
              +-------------------------------+  +-------+
              |           REAL SITE           |  | DECOY |
              +-------------------------------+  +-------+

     Every decision goes to decisions.jsonl. You can overrule any of them.
```

## Telling behaviors apart

| Likely behavior | What sets it apart | Mapped to | Response |
|---|---|---|---|
| Scanner | Many different missing pages within a minute, or names itself a scanner | AML.T0006, T1595.003 | limit |
| Attack attempts | Attack text in addresses, or one address retried with many inputs | AML.T0049, T1190 | slow, then limit |
| Password guessing | 10 or more sign-ins in 5 minutes | no ATLAS match, T1110 | limit |
| Data harvesting | Steps through 15 or more numbered records in order | AML.T0126, T1119 | slow |
| Adaptive intruder (AI agent or person) | A hostile sign, plus pauses to think and a change of tool or approach | the steps it took | limit |
| Snooping | Opens a trap page, or asks for secret or AI settings files | AML.T0003, T0055, T0084 | slow |
| Crawler stepping through records | Same as harvesting, but reads robots.txt first | none | watch only |
| Monitoring tool or crawler | Steady timing, or reads robots.txt, with nothing hostile | none | none |
| Ordinary browser | Sends what browsers send, and loads the page's styling | none | none |

**An AI agent and a careful person can still look the same.** Microsoft's advice is to go by pace,
persistence and volume, because names are easily changed. The guard uses those, and says "AI agent
or person" when it cannot separate them.

A block needs more: 100 different failed pages in a minute, carrying on after being held back 20
times, or using a decoy password. The 100-a-minute figure comes from Microsoft's ARTEX report.

## Three modes

| Mode | What it does | When |
|---|---|---|
| `watch` (default) | Records what it would have done. Touches nothing | First week or two |
| `soft` | Slows, limits, or sends to the decoy | Once `watch` shows no mistakes |
| `full` | The same, plus temporary blocks | Only if you need it |

## Results

Round 6: 135 real sessions through the real Caddy 2.11.9, with rules frozen beforehand.

| Measure | Result | 95% range |
|---|---|---|
| Attack sessions flagged | 56 of 60 (93%) | 84% to 97% |
| Attack sessions given the right type | 56 of 60 (93%) | 84% to 97% |
| Harmless sessions flagged | 0 of 70 (0%) | 0% to 5% |

The same 135 sessions were then repeated in `full` mode:

| Requests that reached the site | Watching | Responding | Change |
|---|---|---|---|
| Nikto | 3,285 | 202 | -94% |
| sqlmap | 3,414 | 206 | -94% |
| dirsearch | 1,502 | 157 | -90% |
| Hydra password guessing | 1,058 | 288 | -73% |
| Page guesser posing as a browser | 329 | 113 | -66% |
| Data harvester | 328 | 316 | -4% |
| **All attacks** | **9,916** | **1,282** | **-87%** |
| **All harmless visitors** | **2,442** | **2,442** | **0%** |

The typical first response came after 0.4 seconds and 8 or 9 requests.

- **Harvesting is barely reduced.** It is only slowed, because real crawlers look similar.
- **The four misses were small:** two 5-page scans, one 6-password attempt and one 12-record harvest.
- **Limited attacks are slowed, not stopped.** Sessions were cut off at 100 seconds, and all ten
  limited sqlmap runs hit that. Given hours, they would send more.
- The five crawlers that ignore robots.txt were not flagged: nothing on this site led them to the trap.
- **A real site gave more false alarms than the lab.** On a live personal site, 170 of 4,097 visits
  over 53 days were flagged, and at least 36 of those (21%) were false alarms. 35 came from visitors
  using a chatbot at `/api/chat`, an address attackers also look for. The lab had no chatbot. List
  your own addresses in `site.json` before using `soft` or `full`. With that done, the same log gave
  35 fewer flags. All 35 visits had used the chatbot, and none had asked for a secret file. The list
  was written after reading this log, so expect less from it on new traffic.
- **AI agents are not in these rates.** One hand-run session by Claude was labeled correctly. It was
  recorded before the freeze and by the tool's author, so it proves little.
- Practice rounds came first and are not counted. The first `full` run was thrown away and repeated,
  because two copies of the test had overlapped.

Recheck: `python3 guard/score_guard.py captures/round6/watch`, or `.../full`.

## Setting it up

For a site served as: Cloudflare Tunnel, then Caddy, then the site.

1. **Look back first.** This changes nothing: `python3 guard/guard.py --read access.log`
   It needs Caddy's JSON access log.
2. Copy the blocks you need from `guard/Caddyfile.example` and set your site's address.
3. **Check that Caddy sees real visitor addresses.** Behind the tunnel, everyone looks like one
   address unless `trusted_proxies` and `client_ip_headers` are set. As a safeguard, the guard never
   acts on private addresses unless told to.
4. Copy `site.example.json` to `site.json` and list addresses that are normal on your site.
5. Start it in `watch`:
   `python3 guard/guard.py --log /var/log/caddy/access.log --trap /staff-archive/`
   List the same trap path in robots.txt, and never link to it.
6. Send `decisions.jsonl` to Loki or Splunk, and alert on level `limit` and above.
7. Allow yourself before turning on `soft`: `python3 guard/guardctl.py allow <address> --hours 720`

If the guard stops, the site keeps working without it. That was tested with the example file.

## Layers the guard doesn't replace

The guard cannot see inside submitted forms, and it covers websites only. These fill the gaps in
a typical small network. **They are a checklist. None of them was tested in this project.**

| Layer | What to do | Why |
|---|---|---|
| Cloudflare | Turn on managed WAF rules and a rate limit for the sign-in page | Stops bulk attacks before they reach home |
| Only one way in | Make sure the site answers only to Caddy | A filter that can be walked around does nothing |
| CrowdSec | Consider its web filter component for form contents | Covers injection sent through forms |
| Firewall, inbound | Keep the web server from starting connections to your other networks | A broken website stays one broken website |
| Firewall, outbound | Let the web server reach only what it needs | Stops many remote shells and data leaks |
| Suricata | Alert when the web server contacts the internet unexpectedly | An early sign that something got through |
| Accounts | Passkeys or another phishing-resistant sign-in for every admin page | Attackers often log in rather than break in |
| Secrets | No passwords or keys in public code or web folders | Automated tools find them quickly |
| Backups | Keep one copy offline, and test a full restore | Recovery when everything else fails |

## Sources, and what each one changed

| Source | What it says | What it changed |
|---|---|---|
| Microsoft Zero Trust library (attached PDF), p. 526 | Agent tools change addresses and names, so use rate limits and bot protection as well as address blocks | Limits come before blocks, and names count for little |
| Same, p. 463 | Test each change without enforcing it, roll out in phases, and be able to reverse it | `watch` is the default, and `guardctl.py` overrules anything |
| Same, p. 525 | Filter every public site, and make sure the filter can't be bypassed | The "only one way in" layer, and the faked-header tests |
| Same, p. 470 | Separate internet-facing systems from the internal network | The firewall layers |
| Same, p. 670 | Automated password spraying tends to have regular timing | Steady timing is measured. It counts as context only, since uptime checks are steady too |
| Same, p. 358 | Measure false positives and time to respond | Both are reported above |
| [Microsoft on ARTEX, 25 Nov](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse) | Pace, persistence and volume separate agents from people. Default names include `artex-enrich` and `norma` | The behavior table, the 100-a-minute block rule, and the ARTEX name check |
| [CISA alert, 30 Nov](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) | Reduce exposure, improve detection, practice response | The layer checklist |

The PDF is 1,524 pages. Its sections on AI-enabled attacks, web protection, detection and password
attacks were read closely. The rest, mostly Microsoft cloud setup, was only searched by keyword.
