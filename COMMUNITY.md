# What other ARTEX projects do, and what Stoppie took from them

Reviewed 27 December 2026. Each project was read, not run.

| Project | Most useful idea | Used here? |
|---|---|---|
| [Xint case study and defense guide](https://xint.io/resources/artex-case-study-and-defense-guide) | Measured ARTEX in a lab, per address | **Yes.** The comparison table in the triage desk |
| [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | A rule for clients that read answers like an AI agent | **Yes.** The clues in the triage desk |
| Same | Real recordings of five scanners | **Yes.** An outside test, in `captures/outside` |
| Same | Decoys with different names on every install | **Planned.** See below |
| [Forests2/StayThere-IDS](https://github.com/Forests2/StayThere-IDS) | An "intrusion story" in plain sentences, and repeat alerts grouped together | **Yes.** "What happened", and "more like this" |
| [humanwill-ai/agentstoryline](https://github.com/humanwill-ai/agentstoryline) | A timeline where every claim links to its evidence | **Partly.** The activity strip and request list. Also handy for replaying ARTEX's own logs |
| [ja1sh/artex-defense](https://github.com/ja1sh/artex-defense) | Alert on a probe followed by a successful sign-in, and keep known false alarms as tests | **Yes.** "Something may have worked", and the test that keeps harmless visits out of the queue |
| [jiwoochris/artex-global](https://github.com/jiwoochris/artex-global) | Its defense guide: carrying on after a refusal is a strong sign | **Already here.** The guard's block rule. The ARTEX program itself was not used |
| [theori-io/aipt-detections](https://github.com/theori-io/aipt-detections) | Rules for Suricata, Sigma and web filters, with false alarms measured | **Worth adding beside Stoppie** |

The rest of the [ARTEX topic page](https://github.com/topics/artex) was copies of the attack tool.

## Three things worth knowing

**A tuned ARTEX is quiet.** Xint's default run sent 2,843 requests in 20 minutes. The tuned run sent
111, with at most 17 missing pages in a minute. A rule that waits for hundreds of requests would miss
it. The guard starts at 5 to 8 missing pages a minute, so it should notice, but that is untested.

**Fast thresholds alone also catch ordinary scanners and shared networks.** Xint made its burst rules
informational for that reason. The desk shows them for comparison and doesn't act on them.

**ThreatDefence's ARTEX runs used a scripted stand-in for the AI.** Their notes say so, and the
recordings are not published. Good for testing signatures, but not evidence of how an AI-driven run
behaves. The lab runs in LAB.md are still needed.

## Worth adding beside Stoppie

Not tested here. Start each one in alert-only mode.

- **Suricata:** the ARTEX rules from ThreatDefence or Theori. They mostly need unencrypted traffic, so
  they fit between Caddy and the site.
- **Splunk:** ThreatDefence has a ready-made app with searches for many agent tools.
- **Your own network:** an ARTEX console normally answers on port 8787. One you didn't set up is a
  serious finding.

## Changes waiting until the ARTEX runs are scored

1. **Give every decoy its own name.** All copies now say "Northgate Supply". Once this is public,
   an attacker could learn to recognize it.
2. Record signs of attack inside submitted forms.
3. Add a decoy search page and a decoy build token.
