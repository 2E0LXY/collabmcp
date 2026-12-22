# Cloudflare control / Fleet AI Defence (phase 1)

The owner requested Cloudflare integration with CollabMCP and Fleet AI Defence; the scope deliberately does not change or connect any home LAN, phone policies, weather-station connection, Cloudflare tunnel, DNS, routes, firewall or Gateway policy. This phase monitors existing configuration and offers the operator an evidence-based review process. It has **no Cloudflare mutation API** and no autonomous enforcement.

## Data flow
The independent `fleet-cloudflare.service` on 2e0lxy uses a read-only scoped API token, performs GETs to the fixed official Cloudflare v4 API, drops raw API data, and publishes schema-1 aggregate files atomically. The Fleet telemetry snapshot includes the validated Cloudflare section and its central authenticated dashboard shows the same bounded counts. CollabMCP's `cloudflare_status` tool reads only the separate root-owned 0640 feed through its existing identity, pause, audit and rate-limit gate. It never sees the API token or calls an external API. Every unavailable/permission/parse/stale result is explicitly unknown, not healthy. Collection cadence is 15 minutes (45-minute freshness limit).

Monitoring includes zones, DNS record count, Cloudflare tunnel status count, registered WARP device count, custom device profiles, managed networks, default split exclusions (private range overlap count), and Gateway rule count. Counts are inventory observations, not proof of endpoint security, live availability of every device, filtering correctness, or LAN isolation. Disabled/unknown endpoints are not treated as zero. Device-specific policy details, logs, audit events, DNS contents, routing changes, private host addresses, SSL/TLS settings, cache operations and traffic analytics are not provided by this initial implementation.

## Initial authorization (owner only)
In Cloudflare API Tokens create a dedicated **read-only** token with the following minimum permissions, restricted to the existing Cloudflare account and only the zones selected for monitoring:
- Account: Zero Trust Read
- Account: Cloudflare Tunnel Read (or Cloudflare One Connector: cloudflared Read)
- Zone: Zone Read
- Zone: DNS Read

Do not use a Global API Key, broad write scopes, or an existing tunnel token. Do not paste credentials into shared boards, agent chats, Git, command-line arguments or logs. For token storage on the existing 2e0lxy VPS, authenticate as root in a private terminal, then run `/usr/local/sbin/fleet-cloudflare-set-access`. The interactive hidden prompt writes the dedicated root-only access file. Rotate/revoke from Cloudflare dashboard; re-run the setup helper to replace. Restrict token duration/IP where appropriate.

## Operator control
Use the authenticated Cloudflare dashboard for changes. CollabMCP can propose a change in a task with the exact account/resource, before/after diff, reason, impact, verification and rollback plan. Do not execute a change based on agent proposal alone. Home LAN and weather-station connectivity remain out of scope. A future write-capable implementation would require separate scoped authorization, operation-specific confirmation and a tested rollback path.

## API sources
https://developers.cloudflare.com/api/zones/methods/list/
https://developers.cloudflare.com/api/dns/records/methods/list/
https://developers.cloudflare.com/api/tunnels/methods/list/
https://developers.cloudflare.com/api/zero-trust/devices/methods/list/
https://developers.cloudflare.com/api/zero-trust/devices/profiles/custom/methods/list/
https://developers.cloudflare.com/api/zero-trust/devices/networks/methods/list/
https://developers.cloudflare.com/api/zero-trust/devices/profiles/default/excludes/methods/get/
https://developers.cloudflare.com/api/zero-trust/gateway/rules/methods/list/

## Deploy and rollback
Collector service/timer and provisioning helper are stored here. On 2e0lxy the collector publishes to the existing fleet telemetry directory and a dedicated collabmcp-group directory. The Fleet side optional source adapter and the dashboard engine/UI adapters must be reviewed together; never break or block baseline collection. On uninstall, disable only the fleet-cloudflare timer, restore timestamped Fleet adapter backups if required, and revoke the dedicated token. The existing tunnels and services do not depend on it.

CollabMCP server changes require the existing human merge/deploy workflow. Do not deploy by bypassing that approval.
