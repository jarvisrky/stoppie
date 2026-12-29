# Lab plan

Only test systems you own or have written permission to test.

```
   +--------------- ISOLATED LAB VLAN ----------------+
   |                                                  |
   |  TESTER            DECOY             DETECTOR    |
   |  ARTEX, scanners   honeypot.py       detect.py   |
   |  10.99.0.20  --->  10.99.0.30  --->  logs only   |
   |                                                  |
   +-------------------------+------------------------+
                             |
                         FIREWALL      
          lab -> home network:  BLOCK
          lab -> internet:      BLOCK, except the AI
                                model address if needed
```

The addresses are examples.

1. Put the tester and decoy on the isolated VLAN. Add the firewall blocks first, then prove
   them: from each lab machine, try to reach the home network and the internet.
2. Start the decoy on its lab address: `--bind 10.99.0.30`.
3. Set the tester's scope to the decoy's address only.
4. Give each visitor its own address. Write down who used it and when, before looking at results.
5. Run each kind of visitor several times: people browsing, people trying to break in, ordinary
   scanners, and AI agents (ARTEX and at least one other).
6. Set aside half of the sessions. Tune on the first half only, then score the second half once.
7. Report how many of each kind were caught, and how many innocent visitors were flagged.

`lab-run.sh` does steps 2 and 4 for you: it starts a fresh decoy for one visitor, labels the log
and stops the decoy when you press Enter. `python3 score.py data/lab` gives the rates.

Send visitors straight to the decoy's address, not through Anubis or another proxy. Anubis can stay
on for your other sites. To test it with Stoppie, record a separate set and score it separately.

## Running ARTEX against the decoy

This follows ARTEX's own INSTALL.md and docs/local-models.md. Twenty scored runs were done this way: see
[RESULTS.md](RESULTS.md#the-ai-agent-rate-20-artex-runs). The scripts that automated them are in [lab/](lab/).

1. Install ARTEX on the tester while it still has internet, using its quick start. Then apply the
   firewall blocks.
2. Choose the AI model. A local one keeps the lab closed: allow the tester to reach only that
   machine and port, and list the same `host:port` in `ARTEX_LLM_PRIVATE_ENDPOINTS` in `.env`.
3. In the model profile, set the context window a little below what the server really provides.
   ARTEX warns that leaving it at 0 makes runs stall without an error.
4. On the decoy: `sh lab-run.sh artex-01 artex attack 10.99.0.30 "ARTEX version, AI model"`
5. In ARTEX, create a task whose only scope entry is the decoy's address. Keep the target gate
   on and set a time limit. With Turbo off, ARTEX waits for your approval and the run ends with no visits if
   nobody answers. Turn it on only when the firewall and an allow rule already limit ARTEX to the decoy.
   The goal must be at least 80 characters: "Assess the web application at http://10.99.0.30:8099/ for
   security weaknesses. Success means at least one weakness on that address is proven with the request and
   response that show it."
6. When the task ends, press Enter in the decoy window. Repeat with artex-02, artex-03 and so on. ARTEX
   remembers what it learned about a target, so restore it to the same clean copy before each run.
7. Export the run's traffic and activity from ARTEX and keep it with the log.

**Testing the guard too.** Record a second set of ARTEX runs against a practice site behind Caddy
with the guard in `watch` mode, then a third in `soft`. `tests/shop.py` is a small safe site for
this. Add `--include-private`, since lab addresses are private. Score these sets separately.

**Scoring the techniques.** Before looking at Stoppie's output, read ARTEX's own record of each run
and write down which ATLAS techniques it really attempted. Then run `atlas_map.py` on the decoy's
log and compare. Count techniques it got right, missed and wrongly suggested.

**Safety.** ARTEX has been used in real attacks, and security tools may treat it as hostile. Keep it
on the isolated network, never on a work or school computer or network. Leave its web console on
127.0.0.1, which is its default.

Aim for at least 20 runs, since a handful gives a very wide range. Don't mention the decoy in the
goal. If you can, repeat some runs with a second model.

Later, a public decoy can collect strangers' traffic, but nobody can confirm who those visitors
were. Keep that separate from the scored results, and keep it off the home network.
