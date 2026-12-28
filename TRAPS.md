# Fake areas for a real site

**Test branch.** Tried here with Nikto and through a real Caddy. Not yet measured on live traffic.

Scanners ask every site for WordPress, `/.env` and phpMyAdmin. If you have none of them, nobody has an
honest reason to ask, so answering with a fake shows you what the visitor does next.

```
              VISITOR
                 |
             +---v---+   /wp-login.php, /.env, ...   +-----------------+
             | CADDY |------------------------------>|  FAKE AREAS     |
             +---+---+                               |  canned text    |
                 | everything else                   |  no way out     |
          +------v-------+                           +--------+--------+
          | YOUR SITE    |                                    | traps.jsonl
          | (unchanged)  |                           +--------v--------+
          +--------------+                           |  TRIAGE DESK    |
                                                     +-----------------+
```

| Group | What it pretends to be |
|---|---|
| `wordpress` | Sign-in page, admin area, XML-RPC, user list |
| `secrets` | `.env` files, `.git/config`, WordPress config backups |
| `php` | phpMyAdmin, phpinfo |
| `ai` | AI agent settings, a tool server, a model list |

## The planted password

Each secret file holds a password made for that one visitor and that one file. It opens nothing.

- **It comes back:** something read the file and acted on it. Basic scanners rarely do, so it points to
  an AI agent, a careful person or a more capable tool. It doesn't tell you which.
- **It comes back from another address:** the two addresses are linked.

The desk marks these visits "Used a planted password" and lists them first.

![A visit that used a password planted for another address](docs/6-planted-password.png)

*From a scripted test, not a real visitor.*

## Set it up

1. Start it:

       cd traps && mkdir -p data && sudo chown 1000 data && docker compose up -d
       docker network connect stoppie-traps caddy

   Add the network to Caddy's own compose file too, or it is lost when that container is recreated.

2. Print the block for your Caddyfile, and paste it inside your site, above the part that serves it:

       python3 traps/traps.py --caddy stoppie-traps:8098

   Leave a group out with `--only wordpress secrets`, and use the same list on the container's command.
   **If your site really uses one of these addresses, leave it out.** Then check and reload:

       docker exec caddy caddy validate --config /etc/caddy/Caddyfile
       docker exec caddy caddy reload --config /etc/caddy/Caddyfile

3. Tell the desk where the log is. Without this, it will warn that a secret file was really served:

       python3 guard/dash.py --log access.log --trap-log traps/data/traps.jsonl

**To undo it:** remove the block, reload Caddy, then `docker compose down` in `traps/`.

## What keeps it safe

- It runs nothing and signs nobody in. Every answer is fixed text.
- It never saves what was typed. A password is only compared with the planted ones, in memory.
- The container is read-only, unprivileged, and on a network with no way out.
- Pages carry no brand or logo and ask search engines to stay away. A convincing copy of a real
  sign-in page could get your domain flagged as phishing.
- If it stops or is flooded, only the fake addresses are affected. Your site keeps answering.

## Limits

- Believable answers may attract more scanning.
- The container can't reach the internet or other machines, but it can still see services on its own
  Docker host. On Docker 28 or newer you can close that too, by adding this under the network:
  `driver_opts: {com.docker.network.bridge.gateway_mode_ipv4: isolated}`
- Other tools that block early, such as CrowdSec, will cut some visits short.
- Someone who knows this project can recognize it, because the code is public.
- It covers web addresses only. Fake SSH or databases need open ports, so keep those off a home network.
- `traps.jsonl` holds visitor addresses. Keep it private.

Tests: `CADDY=/path/to/caddy python3 tests/test_traps.py`
