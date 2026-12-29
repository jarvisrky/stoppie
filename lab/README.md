# The ARTEX lab

The scripts behind the 20 scored ARTEX runs in [RESULTS.md](../RESULTS.md#the-ai-agent-rate-20-artex-runs).
They are here to show how it was done. They fit one particular lab, so read them before you reuse them.

Addresses and machine names have been replaced. `10.99.0.x` is the isolated lab, `192.0.2.x` stands for
the home network, and `labhost` is the Proxmox machine.

```
   AI MODEL (a PC)
        ^
        |  plain chat only
   MODEL FILTER  (on labhost)
        ^
        |  the only way out
   FIREWALL
        |
   +----+---------- ISOLATED LAB -----------+
   |   ARTEX  ---------------->  DECOY      |
   +----------------------------------------+
   Internet, home network and real website: BLOCKED
```

| File | What it does |
|---|---|
| `RULES.txt` | The rules for the batch, written before the first scored run |
| `batch.sh` | Runs a range of tests by itself. Repeats a run only when equipment fails |
| `ctl.sh`, `labctl.sh` | Restore ARTEX to the same clean copy, start a run, save it |
| `rec.sh`, `run.sh`, `look.sh` | Record one run on the decoy, and take a quick look at a log |
| `vm.sh`, `sql.sh` | Run a command in the ARTEX machine, and read its database |
| `model-filter.py` | Lets the lab chat with one AI model and nothing else |
| `stoppie-lab.nft`, `*.service` | Keep lab machines away from the machine that hosts them |
| `rec_extract.py`, `truth.py`, `mktruth.sh` | Read ARTEX's own record and label the techniques it tried |
| `final.py` | Scores the runs, the predictions and the techniques |
| `batch.log` | When each run started and ended, including the outage |

`SCORING.sha256` holds the fingerprints of `truth.py` and `final.py`, taken before anyone saw a result.
`final.py` still matches. `truth.py` doesn't, because the decoy's address in it was replaced for publishing.

**Why the model filter exists.** Some local AI servers do more than chat. On the one used here, a key could
also run code on the PC. The filter passes only plain chat with one named model.

**Safety.** ARTEX has been used in real attacks. Only test systems you own or have written permission to test.
