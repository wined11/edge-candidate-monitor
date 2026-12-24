# Cloud candidate monitor

This monitor tests the TLS and WebSocket handshake for an operator-controlled service on Cloudflare. Its probes carry no proxy credentials or traffic through a residential exit. Results describe the network of the GitHub-hosted runner.

Every scheduled cycle also tests up to 48 public Cloudflare addresses on port 443. Sources are [enhanced-FaaS-in-China](https://github.com/xingpingcn/enhanced-FaaS-in-China), [IPDB](https://github.com/ymyuuu/IPDB) and a small historical reserve. Three handshake attempts per address determine the ranking. At least two must pass. Prefer three successes, then lower median plus half the range.

The [extended feed](https://raw.githubusercontent.com/wined11/edge-candidate-monitor/monitor-state/preferred.txt) on monitor-state contains 15 to 20 public candidates. Fewer than 15 qualifying addresses preserve the last good file. Only public sources enter this file. Manual mode `shortlist` updates this file alone. The original feed keeps its existing size and three-strike replacement policy. Its reader accepts 2 to 20 addresses. A scheduled run or external dispatch is expected every 30 minutes.

The repository's `monitor-state` branch stores endpoint digests and recent timing samples. The public repository and job output contain no private target hostname, subscription address, or publish credential.

## Configuration

Set the `PREFERRED_FEED`, `PROBE_TARGET`, `PREFERRED_PUBLISH_KEY` and `CANDIDATE_SEEDS` repository secrets. Create the `monitor-state` branch. The existing feed serves lines of `IPv4:port` at `/ips.txt` and accepts an authenticated `PUT` at `/api/ips`.

Run the workflow manually in `dry-run` mode to test the connection. The `MONITOR_ENABLED` repository variable enables scheduled runs when set to `true`.

## Local Windows retest

Use Python 3.10+, PyYAML, Windows curl and Clash Verge Rev with its default installation paths. In PowerShell supply the current VLESS WebSocket front IP, expected static SOCKS5 exit IPv4 and physical adapter name.

```powershell
py -3.14 -B local_retest.py --front $front --exit $exitIP --interface $adapter --output ..\local-results
```

The separate core listens on loopback. It uses the active local profile and deletes its temporary config after startup. Credentials stay on the PC. Keep results outside Git. Each candidate must match the fixed exit via Cloudflare trace before and after two cold Google and GitHub homepage requests each. The output records milliseconds in Google, GitHub, Google, GitHub order for complete rows. Zero means failure. Rank by median plus half the range. The local preferred.txt is replaced only if at least 15 pass. No automatic modification of the live proxy group. Rerun after changing networks. Use `python -B -m unittest` for offline cloud tests.
