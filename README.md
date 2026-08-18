# Pi Network Guardian

A small Raspberry Pi service that identifies common connectivity failures and host-security signals, then shows them on a local web dashboard and optionally sends webhook notifications.

Telegram is the recommended primary interface: it lets you check the Pi from a private chat and sends alerts without exposing an inbound port.

## What it monitors

- default gateway reachability
- DNS resolution
- external HTTPS reachability
- periodic download-speed samples (5 MB/hour by default)
- SSH root/password-login settings (when SSH config is mounted)
- TCP/UDP services listening beyond localhost
- passive inventory of devices already visible in the Pi's ARP table
- a persistent incident timeline for connectivity changes and newly observed devices

This is monitoring, not an intrusion-detection system. Device inventory is passive: it does not scan other machines or change firewall/SSH settings.

## Deploy on Raspberry Pi OS

1. Install Docker Engine and the Compose plugin using Docker's official Raspberry Pi OS instructions.
2. Copy this directory to the Pi, then enter it.
3. Create configuration: `cp .env.example .env`.
4. For Telegram, create a bot through [@BotFather](https://t.me/BotFather), start a chat with it, and set `TELEGRAM_BOT_TOKEN` plus your numeric `TELEGRAM_CHAT_ID` in `.env`. (You can obtain the chat ID from a bot such as @userinfobot.)
5. Add a Slack, Discord, or compatible incoming webhook only if you also want that notification channel.
6. Start it: `docker compose up -d --build`
7. Optionally open `http://PI_ADDRESS:8080` from your local network.

Useful commands:

```sh
docker compose logs -f
docker compose restart
docker compose down
```

## Security notes

The service intentionally uses host networking and host PID visibility so it can inspect the Pi's actual network listeners. Do not publish port 8080 to the public internet. Use a VPN or an authenticated reverse proxy for remote access.

The dashboard sends its status only to its configured webhook. No telemetry is collected.

## Telegram commands

- `/status` — gateway, DNS, and internet health
- `/devices` — recently observed local-network devices
- `/incidents` or `/timeline` — latest outages, recoveries, and new-device alerts
- `/help` — command list
- `/speed` — request a fresh download-speed sample
- `/wifi` — Wi-Fi link state and signal when the Pi uses Wi-Fi
- `/security` — SSH and exposed-service review
- `/services` — configured local service checks
- `/device MAC Friendly name` — assign a name to an observed device
- `/daily on` or `/daily off` — enable or disable the daily report
- `/quiet on` or `/quiet off` — pause noncritical Telegram notifications

The configured `TELEGRAM_CHAT_ID` is an allow-list: the bot ignores commands from all other chats. It uses outbound long polling, so you do not need to make the Pi publicly reachable.

`/block` and `/reboot` intentionally do not take action yet. Router blocking needs a router-specific, least-privilege integration, and rebooting needs privileged host access. Both require an explicit configuration decision.

## Speed samples

`/status` includes the most recent Pi-side throughput sample. It uses four parallel 10 MB streams for both download and upload, plus latency and jitter, every six hours by default (about 320 MB/day). `/speed` runs a test on demand. Change `SPEED_TEST_INTERVAL_SECONDS`, `SPEED_TEST_BYTES`, or `SPEED_PARALLEL_STREAMS` in `.env`, or set the interval to `0` to turn scheduled tests off. This is closer to a consumer speed test, although results can still differ by device and chosen test server.

## 24/7 operation

`restart: unless-stopped` makes Docker automatically restart the service after a crash or Pi reboot, as long as Docker itself is enabled on boot (normally the default after installation). The alert cooldown prevents repeated outage messages; recovery is recorded and sent once connectivity returns. The SQLite timeline and device inventory live in Docker's persistent `guardian-data` volume.

Connectivity is checked every 60 seconds by default. Set `CHECK_INTERVAL_SECONDS=30` in `.env` if you want faster detection (15 seconds is the minimum). A total internet outage also prevents Telegram from being reached, so the Pi cannot deliver a Telegram alert until the connection returns; it will send the recovery alert then. Immediate out-of-band outage notification requires an independent path such as a cellular/SMS modem or a separate internet connection.

## GitHub builds and automatic Pi updates

The repository includes a GitHub Actions workflow that builds a native ARM64 image and publishes it to GitHub Container Registry (GHCR) whenever `main` changes. The Pi uses `docker-compose.remote.yml`, which has no local build step. A systemd timer checks GHCR every five minutes and applies an image update if one exists.

After creating an empty GitHub repository and pushing this directory to its `main` branch, make its `pi-network-guardian` GHCR package public (or authenticate the Pi to GHCR for a private package). On the Pi, set `IMAGE=ghcr.io/YOUR_GITHUB_ACCOUNT/pi-network-guardian:latest` in `.env`, then run:

```sh
chmod +x ~/pi-network-guardian/deploy-update.sh
sudo cp ~/pi-network-guardian/pi-network-guardian-update.service /etc/systemd/system/
sudo cp ~/pi-network-guardian/pi-network-guardian-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pi-network-guardian-update.timer
sudo systemctl start pi-network-guardian-update.service
```

Check the deployment timer with `systemctl list-timers pi-network-guardian-update.timer`. The Pi keeps its `.env` file locally for private Telegram credentials; do not commit that file.
