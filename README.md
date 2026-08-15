# VPS Gurad — Multi-Attack Detection & Auto-Block

A defensive VPS monitoring tool: a central web dashboard, one lightweight
agent per protected VPS, automatic host-firewall blocking, and an optional
kernel-level rate-limiting layer underneath it.

## Important — read this first

No host-level program can truthfully provide "100% protection against all
attacks." A large enough volumetric flood can saturate your upstream
network bandwidth before any of that traffic even reaches this tool —
by the time a packet arrives at your VPS for inspection, the pipe is
already full. **Put your VPS provider's upstream DDoS mitigation in front
of this tool as the first layer.** This tool is the second layer: it
detects and blocks attack patterns that make it past your upstream, at
the host level, in real time.

This tool focuses on connection/request-rate abuse and suspicious source
IPs. It intentionally does not inspect packet payloads, passwords, or
private content beyond the minimum needed to spot a login-brute-force
attempt (source IP and pass/fail, never the password itself).

## What it detects and blocks

| Detector | Layer | What it catches |
|---|---|---|
| Connection flood | Host, TCP | High/rapidly-rising raw connection count from one source |
| SYN flood | Host, TCP | Half-open (SYN-RECV) connection bursts — classic resource-exhaustion |
| Port scan | Host, TCP | Many distinct destination ports touched fast by one source |
| SSH / login brute force | Host, auth log | Repeated failed logins from one source in a rolling window |
| UDP flood | Host, UDP | High UDP packet/socket volume from one source (a signal, not proof — UDP is connectionless) |
| HTTP flood (Layer 7) | Application, nginx/Apache log | High real-request rate from one source — catches floods that hold few raw connections open but fire requests fast, which the TCP-level detectors structurally cannot see |
| Kernel-level SYN/UDP rate limit | Kernel, iptables | Optional second layer (`kernel-hardening.sh`) that drops excess packets in-kernel, before they reach the agent at all — faster than any userspace polling loop |

Each protected VPS runs its own agent and blocks locally via that VPS's
own firewall. All agents report to one central dashboard for visibility
across your whole fleet.

## Install

Requires Node.js 20+.

```bash
npm install
node setup.js
npm start
```

`setup.js` will ask how many VPS agents will report to this dashboard.
Answer `1` for a single-server setup, or the real count for a multi-VPS
fleet — this generates a separate authentication token per agent in
`agents.json` so a compromised agent's token can't be used to impersonate
another VPS.

Setup creates `config.json` (and `agents.json`, if multi-agent) with mode
`600` automatically. You do not need to create these by hand.

Open the dashboard on the box it runs on:

`http://127.0.0.1:8787`

For remote administration, use an SSH tunnel or a properly authenticated
HTTPS reverse proxy. **Do not expose the raw dashboard to the public
internet.**

## Start the agent

Single VPS, foreground (good for a first test):

```bash
sudo node agent.js          # Linux
```

```powershell
# Windows — run PowerShell as Administrator
node agent.js
```

Multi-VPS fleet — on each additional VPS, point it at the central
dashboard and give it its own token/label from `agents.json`:

```bash
VPS_GURAD_SERVER=https://your-dashboard-host \
VPS_GURAD_AGENT_TOKEN=<one token from agents.json> \
VPS_GURAD_AGENT_ID=vps-2 \
sudo node agent.js
```

**For anything beyond a quick test, run both the agent and the dashboard
under systemd instead of a foreground terminal** — see
`systemd/README.md` for the two-command install. This is what makes the
tool survive reboots and auto-restart after a crash, i.e. actually run
24/7 rather than depending on someone leaving an SSH session open.

## Kernel-level rate limiting (recommended, Linux only)

A second, faster line of defense underneath the agent — drops excess SYN
and UDP packets per source IP in the kernel, before they ever reach
Node.js. The agent's detectors poll every 5 seconds; this acts in
microseconds.

```bash
sudo ./kernel-hardening.sh          # install (safe to re-run any time)
sudo ./kernel-hardening.sh --status # see rule hit counts
sudo ./kernel-hardening.sh --remove # fully uninstall
```

Read the comments at the top of the script before running it — it edits
your live firewall. In short: SSH gets its own separate, more generous
limit so a flood against any other port can never lock you out over SSH;
defaults are deliberately generous so a page going viral or an office NAT
sending many users doesn't get caught; everything lives in one dedicated,
fully removable chain and never touches your other iptables rules.

If installed under systemd (see above), this re-runs automatically on
every agent start/reboot — iptables rules normally don't survive a
reboot on their own, so without systemd you'd need to re-run this by hand
after any restart.

## What is protected

- Connection floods, SYN floods, port scans, SSH/login brute force, UDP
  floods, and HTTP (Layer 7) floods — see the detector table above
- Optional kernel-level SYN/UDP rate limiting, underneath the agent
- Temporary automatic source-IP blocking, per VPS, via that VPS's own
  firewall (Linux iptables dedicated chain / Windows Defender Firewall)
- Bounded in-memory tracking everywhere (capped maps/sets) — the tool
  itself cannot become a resource-exhaustion problem under real attack
  volume
- Central dashboard authentication, scrypt password hashing, timing-safe
  comparisons, per-agent tokens for multi-VPS setups
- HTTP security headers on the dashboard
- No raw packet payload logging, no password logging

## Production recommendations

- Put upstream/provider DDoS mitigation in front of the VPS — this tool
  is the second layer, not a replacement for the first.
- Run both the agent and the dashboard under systemd (`systemd/README.md`)
  rather than a foreground terminal, for real 24/7 operation.
- Install the kernel-level rate limiting (`kernel-hardening.sh`) on every
  Linux VPS.
- Keep `config.json` and `agents.json` mode `600`.
- Keep the dashboard bound to localhost; use an SSH tunnel or an
  authenticated HTTPS reverse proxy for remote access.
- Give each VPS in a multi-agent fleet its own token from `agents.json` —
  never share one token across VPS instances.
- Tune the thresholds in `config.json` for your actual traffic (a busy
  public site's normal connection rate looks different from a quiet API
  box's) rather than relying on the defaults unmodified.
- Back up your firewall configuration before first deployment.
- Do not publish `config.json` or `agents.json`.

## Tests

`tests/` contains the automated checks written while building this —
detector scoring logic against synthetic attack scenarios, the IPv6
connection-parsing fix, server-side security logic (password hashing,
timing-safe comparisons, token lookup), and the HTTP-flood log tailer
against realistic nginx/Apache log lines including log rotation. Run any
of them directly with `node tests/<file>.mjs`; each prints PASS/FAIL per
check.
