# The endless maze

**Test branch.** Checked with scripts and a real Caddy. Not yet tried against a real AI attack tool.

A block tells an attacker to move on to the next target. The maze keeps them busy instead. It looks like
a staff handbook, and there is no last page.

- **AI agents** must add up figures from the current section and a batch number from two sections back.
- **Plain crawlers** get links that always work and never run out.
- **Everything else** waits a little longer for each answer, from 1 second up to 8.

It only answers requests. It never contacts a visitor, runs code on their machine or gives an AI orders.

## Turn it on

1. Update the `handle_errors` block in your Caddyfile from `guard/Caddyfile.example`. Without that change,
   a visitor being held reaches your real site if the maze stops.
2. Stop the decoy, and start the maze on the same port:
   `python3 maze.py --trusted-proxy 127.0.0.1/32`
3. Add `--maze` to the guard, in `soft` or `full` mode:
   `python3 guard/guard.py --log /var/log/caddy/access.log --mode soft --maze`

Only visitors at level `limit` or `block` go in. They stay for as long as they keep asking, plus 15 minutes.
With `--maze` the guard never blocks. Let someone out with `python3 guard/guardctl.py allow <address>`.

## What it costs

Measured by a script that solved every section, with waiting turned off:

| Pages | Your upload | Your computing | Tokens to read it once | Tokens if the tool re-reads everything each time |
|---|---|---|---|---|
| 10 | 0.08 MB | 0.01 s | 21,000 | 0.1 million |
| 100 | 0.84 MB | 0.07 s | 210,000 | 10.6 million |
| 200 | 1.68 MB | 0.12 s | 420,000 | 42 million |

Tokens are estimates, at 4 characters each. Tools that shorten or cache their history pay much less.
300 visitors held at once used 29 MB of memory.

There is no page limit per visitor. `--max-mb-day` (2,048 by default) protects your own connection: past it,
pages get short, but the maze carries on.

## Limits

- An agent can notice the maze and leave. A script written for it can solve it without any AI.
- An attacker who changes address starts over as a new visitor.
- A visitor who looks like a real browser is refused instead of held, so a person flagged by mistake sees
  a short notice. Tools that drive a real browser avoid the maze this way. `--include-browsers` changes that.
- The AI bill may belong to someone whose account was stolen.

Tests: `CADDY=/path/to/caddy python3 tests/test_maze.py`
