import asyncio
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

INTERVAL = max(15, int(os.getenv("CHECK_INTERVAL_SECONDS", "60")))
COOLDOWN = max(60, int(os.getenv("ALERT_COOLDOWN_SECONDS", "900")))
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").strip()
CHECK_URL = os.getenv("CHECK_URL", "https://connectivitycheck.gstatic.com/generate_204")
DNS_HOST = os.getenv("DNS_HOST", "example.com")
DEVICE_INTERVAL = max(60, int(os.getenv("DEVICE_SCAN_INTERVAL_SECONDS", "300")))
SPEED_INTERVAL = max(0, int(os.getenv("SPEED_TEST_INTERVAL_SECONDS", "21600")))
SPEED_BYTES = min(max(1_000_000, int(os.getenv("SPEED_TEST_BYTES", "10000000"))), 25_000_000)
SPEED_STREAMS = min(max(1, int(os.getenv("SPEED_PARALLEL_STREAMS", "4"))), 8)
SPEED_URL = os.getenv("SPEED_TEST_URL", "https://speed.cloudflare.com/__down")
SPEED_UPLOAD_URL = os.getenv("SPEED_UPLOAD_URL", "https://speed.cloudflare.com/__up")
DAILY_REPORT_HOUR = min(max(0, int(os.getenv("DAILY_REPORT_HOUR", "9"))), 23)
SERVICE_TARGETS = os.getenv("SERVICE_TARGETS", "").strip()
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
DB_PATH = "/data/guardian.db"
state = {"last_check": None, "checks": [], "security": [], "history": deque(maxlen=100), "devices": [], "speed": None, "wifi": None, "services": [], "alerted": {}}


def database():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, level TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, name TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS speed_samples (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, mbps REAL NOT NULL, bytes INTEGER NOT NULL, duration_ms INTEGER NOT NULL, upload_mbps REAL, latency_ms REAL, jitter_ms REAL)")
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    columns = {row[1] for row in conn.execute("PRAGMA table_info(devices)")}
    if "name" not in columns:
        conn.execute("ALTER TABLE devices ADD COLUMN name TEXT")
    speed_columns = {row[1] for row in conn.execute("PRAGMA table_info(speed_samples)")}
    for column in ("upload_mbps", "latency_ms", "jitter_ms"):
        if column not in speed_columns:
            conn.execute(f"ALTER TABLE speed_samples ADD COLUMN {column} REAL")
    return conn


def setting(key, default=""):
    with database() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_setting(key, value):
    with database() as conn:
        conn.execute("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def record_event(level, kind, title, detail):
    now = int(time.time())
    with database() as conn:
        conn.execute("INSERT INTO events(at, level, kind, title, detail) VALUES (?, ?, ?, ?, ?)", (now, level, kind, title, detail))
        conn.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 500)")


def recent_events():
    with database() as conn:
        rows = conn.execute("SELECT at, level, kind, title, detail FROM events ORDER BY id DESC LIMIT 100").fetchall()
    return [{"at": r[0], "level": r[1], "kind": r[2], "title": r[3], "detail": r[4]} for r in rows]


def speed_url(url, bytes_count):
    return f"{url}{'&' if '?' in url else '?'}bytes={bytes_count}"


def latency_and_jitter():
    values = []
    for _ in range(5):
        started = time.monotonic()
        try:
            with urllib.request.urlopen(urllib.request.Request(speed_url(SPEED_URL, 0), headers={"User-Agent": "PiNetworkGuardian/1.0"}), timeout=10) as response:
                response.read(1)
            values.append((time.monotonic() - started) * 1000)
        except urllib.error.URLError:
            continue
    if not values:
        return None, None
    jitter = sum(abs(values[i] - values[i - 1]) for i in range(1, len(values))) / max(1, len(values) - 1)
    return round(sum(values) / len(values), 1), round(jitter, 1)


def transfer_stream(direction):
    started = time.monotonic()
    headers = {"User-Agent": "PiNetworkGuardian/1.0"}
    if direction == "download":
        with urllib.request.urlopen(urllib.request.Request(speed_url(SPEED_URL, SPEED_BYTES), headers=headers), timeout=60) as response:
            bytes_count = sum(len(chunk) for chunk in iter(lambda: response.read(64 * 1024), b""))
    else:
        payload = b"0" * SPEED_BYTES
        request = urllib.request.Request(SPEED_UPLOAD_URL, data=payload, headers={**headers, "Content-Type": "application/octet-stream"}, method="POST")
        with urllib.request.urlopen(request, timeout=60) as response:
            response.read()
        bytes_count = len(payload)
    return bytes_count, started, time.monotonic()


def measure_network_speed():
    """Measure throughput with parallel streams, plus baseline latency and jitter."""
    latency_ms, jitter_ms = latency_and_jitter()
    rates = {}
    try:
        for direction in ("download", "upload"):
            with ThreadPoolExecutor(max_workers=SPEED_STREAMS) as executor:
                results = list(executor.map(transfer_stream, [direction] * SPEED_STREAMS))
            total_bytes = sum(item[0] for item in results)
            elapsed = max(item[2] for item in results) - min(item[1] for item in results)
            rates[direction] = round(total_bytes * 8 / elapsed / 1_000_000, 1) if elapsed > 0 else 0
        sample = {
            "at": int(time.time()), "mbps": rates["download"], "upload_mbps": rates["upload"],
            "latency_ms": latency_ms, "jitter_ms": jitter_ms,
            "bytes": SPEED_BYTES * SPEED_STREAMS, "duration_ms": 0,
        }
        with database() as conn:
            conn.execute(
                "INSERT INTO speed_samples(at, mbps, bytes, duration_ms, upload_mbps, latency_ms, jitter_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sample["at"], sample["mbps"], sample["bytes"], sample["duration_ms"], sample["upload_mbps"], sample["latency_ms"], sample["jitter_ms"]),
            )
            conn.execute("DELETE FROM speed_samples WHERE id NOT IN (SELECT id FROM speed_samples ORDER BY id DESC LIMIT 500)")
        state["speed"] = sample
    except (urllib.error.URLError, OSError):
        return


def last_speed_sample():
    with database() as conn:
        row = conn.execute("SELECT at, mbps, bytes, duration_ms, upload_mbps, latency_ms, jitter_ms FROM speed_samples ORDER BY id DESC LIMIT 1").fetchone()
    return {"at": row[0], "mbps": row[1], "bytes": row[2], "duration_ms": row[3], "upload_mbps": row[4], "latency_ms": row[5], "jitter_ms": row[6]} if row else None


def run(command, timeout=8):
    try:
        return subprocess.run(command, text=True, capture_output=True, timeout=timeout).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return ""


def gateway():
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 2 and fields[1] == "00000000":
                raw = bytes.fromhex(fields[2])
                return socket.inet_ntoa(raw[::-1])
    except OSError:
        pass
    return None


def ping(host):
    executable = shutil.which("ping")
    if not executable:
        return False, "ping utility unavailable"
    result = subprocess.run([executable, "-c", "1", "-W", "3", host], text=True, capture_output=True, timeout=5)
    return result.returncode == 0, "reachable" if result.returncode == 0 else "no reply"


def probe(name, fn, severity="critical"):
    started = time.monotonic()
    try:
        ok, detail = fn()
    except Exception as exc:
        ok, detail = False, str(exc)
    return {"name": name, "ok": ok, "detail": detail, "severity": severity, "latency_ms": round((time.monotonic() - started) * 1000)}


def internet_http():
    request = urllib.request.Request(CHECK_URL, headers={"User-Agent": "PiNetworkGuardian/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            return 200 <= response.status < 400, f"HTTP {response.status}"
    except urllib.error.URLError as exc:
        return False, f"request failed: {exc.reason}"


def dns_lookup():
    try:
        addresses = socket.getaddrinfo(DNS_HOST, 443, type=socket.SOCK_STREAM)
        return bool(addresses), f"resolved {len(addresses)} address record(s)"
    except socket.gaierror as exc:
        return False, str(exc)


def read_host(path):
    try:
        return Path("/host" + path).read_text(errors="ignore")
    except OSError:
        return ""


def security_checks():
    findings = []
    ssh = read_host("/etc/ssh/sshd_config")
    if ssh:
        compact = "\n".join(line.split("#", 1)[0].strip() for line in ssh.splitlines())
        if re.search(r"(?im)^PermitRootLogin\s+yes\b", compact):
            findings.append({"level": "high", "title": "SSH root login enabled", "detail": "Set PermitRootLogin no in sshd_config."})
        if re.search(r"(?im)^PasswordAuthentication\s+yes\b", compact):
            findings.append({"level": "medium", "title": "SSH password authentication enabled", "detail": "Prefer SSH keys; disable password authentication after verifying key access."})
    else:
        findings.append({"level": "info", "title": "SSH configuration unavailable", "detail": "The /etc/ssh mount was not available to the container."})

    listeners = run(["ss", "-lntup"], timeout=5)
    exposed = []
    for line in listeners.splitlines()[1:]:
        if "127.0.0.1" not in line and "[::1]" not in line:
            exposed.append(line)
    if exposed:
        findings.append({"level": "info", "title": f"{len(exposed)} listening service(s) exposed", "detail": "Review services you do not expect: " + "; ".join(exposed[:4])})
    return findings


def wifi_status():
    interfaces = [line.split()[-1] for line in run(["iw", "dev"], timeout=5).splitlines() if line.strip().startswith("Interface ")]
    if not interfaces:
        return {"ok": None, "detail": "No Wi-Fi interface detected (the Pi may be using Ethernet)."}
    details = []
    connected = True
    for interface in interfaces:
        link = run(["iw", "dev", interface, "link"], timeout=5)
        if "Not connected" in link:
            connected = False
            details.append(f"{interface}: not connected")
        else:
            signal = re.search(r"signal:\s*(-?\d+\s*dBm)", link)
            ssid = re.search(r"SSID:\s*(.+)", link)
            description = f"{interface}: " + (ssid.group(1) if ssid else "connected")
            if signal:
                description += f" ({signal.group(1)})"
            details.append(description)
    return {"ok": connected, "detail": "; ".join(details)}


def service_checks():
    results = []
    for target in filter(None, (item.strip() for item in SERVICE_TARGETS.split(","))):
        parts = [part.strip() for part in target.split("|")]
        if len(parts) != 3:
            results.append({"name": target, "ok": False, "detail": "invalid SERVICE_TARGETS entry"})
            continue
        name, host, port = parts
        try:
            with socket.create_connection((host, int(port)), timeout=5):
                results.append({"name": name, "ok": True, "detail": f"{host}:{port} reachable"})
        except (OSError, ValueError) as exc:
            results.append({"name": name, "ok": False, "detail": f"{host}:{port} unavailable ({exc})"})
    return results


def send_alert(failures):
    if not (WEBHOOK_URL or (TELEGRAM_TOKEN and TELEGRAM_CHAT_ID)) or not failures:
        return
    now = time.time()
    key = "|".join(sorted(item["name"] for item in failures))
    if now - state["alerted"].get(key, 0) < COOLDOWN:
        return
    message = "Pi Network Guardian alert: " + ", ".join(f'{f["name"]} ({f["detail"]})' for f in failures)
    notify(message, {"failures": failures})
    state["alerted"][key] = now


def send_webhook(text, data=None):
    if not WEBHOOK_URL:
        return
    try:
        body = json.dumps({"text": text, "data": data or {}, "timestamp": int(time.time())}).encode()
        req = urllib.request.Request(WEBHOOK_URL, data=body, headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=8).close()
    except urllib.error.URLError:
        pass


def telegram_request(method, payload=None, timeout=12):
    if not TELEGRAM_TOKEN:
        return None
    data = json.dumps(payload or {}).encode()
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/{method}", data=data,
        headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())
    except (urllib.error.URLError, json.JSONDecodeError):
        return None


def send_telegram(text, force=False):
    if TELEGRAM_TOKEN and TELEGRAM_CHAT_ID and (force or setting("quiet", "off") != "on"):
        telegram_request("sendMessage", {"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=8)


def notify(text, data=None, critical=True):
    send_webhook(text, data)
    send_telegram(text, force=critical)


def status_message():
    if not state["last_check"]:
        return "Pi Network Guardian is starting its first check."
    failures = [c for c in state["checks"] if not c["ok"]]
    if failures:
        return "Network attention required:\n" + "\n".join(f"• {c['name']}: {c['detail']}" for c in failures)
    message = f"Network healthy ✓\nLast check: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(state['last_check']))}\nDevices known: {len(state['devices'])}"
    if state["speed"]:
        message += f"\nSpeed: ↓ {state['speed']['mbps']} Mbps · ↑ {state['speed'].get('upload_mbps', '—')} Mbps"
        if state["speed"].get("latency_ms") is not None:
            message += f" · {state['speed']['latency_ms']} ms latency · {state['speed']['jitter_ms']} ms jitter"
    if state["wifi"]:
        message += f"\nWi-Fi: {state['wifi']['detail']}"
    return message


def devices_message():
    devices = state["devices"][:20]
    if not devices:
        return "No devices observed yet. The passive inventory will populate from the Pi's ARP table."
    return "Known network devices:\n" + "\n".join(f"• {d['name'] + ' — ' if d.get('name') else ''}{d['ip']} — {d['mac']}" for d in devices)


def incidents_message():
    events = recent_events()[:10]
    if not events:
        return "No incidents have been recorded."
    return "Recent incidents:\n" + "\n".join(f"• {time.strftime('%m-%d %H:%M', time.localtime(e['at']))} — {e['title']}" for e in events)


def security_message():
    findings = state["security"]
    if not findings:
        return "Security review: no findings."
    return "Security review:\n" + "\n".join(f"• [{f['level'].upper()}] {f['title']} — {f['detail']}" for f in findings)


def services_message():
    if not SERVICE_TARGETS:
        return "No services configured. Add SERVICE_TARGETS in .env, e.g. Home Assistant|192.168.1.20|8123"
    results = state["services"]
    return "Service checks:\n" + "\n".join(f"• {r['name']}: {'healthy' if r['ok'] else 'FAILED'} — {r['detail']}" for r in results)


def maybe_send_daily_report():
    now = time.localtime()
    date = time.strftime("%Y-%m-%d", now)
    if now.tm_hour == DAILY_REPORT_HOUR and setting("daily", "on") == "on" and setting("last_daily") != date:
        set_setting("last_daily", date)
        send_telegram("Daily Pi Network Guardian report:\n" + status_message())


def telegram_commands():
    """Long-poll Telegram; no public inbound port or webhook is required."""
    offset = None
    while True:
        payload = {"timeout": 20, "allowed_updates": ["message"]}
        # Telegram accepts an absent offset on the initial poll; sending null is invalid.
        if offset is not None:
            payload["offset"] = offset
        result = telegram_request("getUpdates", payload, timeout=30)
        if not result or not result.get("ok"):
            time.sleep(5)
            continue
        for update in result.get("result", []):
            offset = update.get("update_id", 0) + 1
            message = update.get("message", {})
            chat_id = str(message.get("chat", {}).get("id", ""))
            if not TELEGRAM_CHAT_ID or chat_id != TELEGRAM_CHAT_ID:
                continue
            text = message.get("text", "").strip()
            command = text.split(maxsplit=1)[0].split("@", 1)[0].lower() if text else ""
            if command == "/status":
                send_telegram(status_message(), force=True)
            elif command == "/devices":
                send_telegram(devices_message(), force=True)
            elif command in ("/incidents", "/timeline"):
                send_telegram(incidents_message(), force=True)
            elif command == "/security":
                send_telegram(security_message(), force=True)
            elif command == "/wifi":
                state["wifi"] = wifi_status()
                send_telegram("Wi-Fi: " + state["wifi"]["detail"], force=True)
            elif command == "/services":
                state["services"] = service_checks()
                send_telegram(services_message(), force=True)
            elif command == "/speed":
                usage_mb = SPEED_BYTES * SPEED_STREAMS * 2 / 1_000_000
                send_telegram(f"Running a full speed test (about {usage_mb:.0f} MB)…", force=True)
                measure_network_speed()
                send_telegram(status_message() if state["speed"] else "Speed test failed.", force=True)
            elif command == "/quiet":
                choice = text.split(maxsplit=1)[1].lower() if len(text.split(maxsplit=1)) > 1 else ""
                if choice in ("on", "off"):
                    set_setting("quiet", choice)
                    send_telegram(f"Quiet mode is {choice}. Critical outage alerts still arrive.", force=True)
                else:
                    send_telegram("Use /quiet on or /quiet off.", force=True)
            elif command == "/daily":
                choice = text.split(maxsplit=1)[1].lower() if len(text.split(maxsplit=1)) > 1 else ""
                if choice in ("on", "off"):
                    set_setting("daily", choice)
                    send_telegram(f"Daily reports are {choice} (scheduled for {DAILY_REPORT_HOUR:02d}:00).", force=True)
                else:
                    send_telegram("Use /daily on or /daily off.", force=True)
            elif command == "/device":
                parts = text.split(maxsplit=2)
                if len(parts) == 3:
                    with database() as conn:
                        changed = conn.execute("UPDATE devices SET name = ? WHERE mac = ?", (parts[2], parts[1].lower())).rowcount
                    discover_devices()
                    send_telegram("Device name saved." if changed else "That MAC address is not in the observed-device list.", force=True)
                else:
                    send_telegram("Use /device AA:BB:CC:DD:EE:FF Friendly name", force=True)
            elif command == "/block":
                send_telegram("Router blocking is not enabled. It needs your router model and a dedicated, least-privilege router integration.", force=True)
            elif command == "/reboot":
                send_telegram("Remote reboot is disabled until explicitly configured; it requires privileged host access.", force=True)
            elif command in ("/help", "/start"):
                send_telegram("Pi Network Guardian commands:\n/status — connectivity health\n/speed — fresh download sample\n/wifi — Wi-Fi connection details\n/security — SSH and exposed-service review\n/services — configured service checks\n/devices — observed LAN devices\n/device MAC Name — name a device\n/incidents — recent events\n/daily on|off — scheduled status report\n/quiet on|off — pause noncritical notices\n/block, /reboot — show safety requirements", force=True)


def discover_devices():
    """Passively inventory devices the Pi has already learned through ARP."""
    arp = read_host("/proc/net/arp")
    found = []
    for line in arp.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 4 and fields[3] != "00:00:00:00:00:00":
            found.append({"ip": fields[0], "mac": fields[3].lower(), "interface": fields[5] if len(fields) > 5 else "unknown"})
    now = int(time.time())
    new = []
    with database() as conn:
        existing = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        for device in found:
            row = conn.execute("SELECT mac FROM devices WHERE mac = ?", (device["mac"],)).fetchone()
            if row is None:
                conn.execute("INSERT INTO devices(mac, ip, first_seen, last_seen) VALUES (?, ?, ?, ?)", (device["mac"], device["ip"], now, now))
                if existing:
                    new.append(device)
            else:
                conn.execute("UPDATE devices SET ip = ?, last_seen = ? WHERE mac = ?", (device["ip"], now, device["mac"]))
        rows = conn.execute("SELECT mac, ip, name, first_seen, last_seen FROM devices ORDER BY last_seen DESC").fetchall()
    state["devices"] = [{"mac": r[0], "ip": r[1], "name": r[2], "first_seen": r[3], "last_seen": r[4]} for r in rows]
    for device in new:
        title = "New device observed on your network"
        detail = f'{device["ip"]} ({device["mac"]}) via {device["interface"]}'
        record_event("medium", "new_device", title, detail)
        notify(f"Pi Network Guardian: {title} — {detail}", device, critical=False)


def perform_check():
    route = gateway()
    checks = []
    if route:
        checks.append(probe("Gateway", lambda: ping(route)))
    else:
        checks.append({"name": "Gateway", "ok": False, "detail": "no default route found", "severity": "critical", "latency_ms": 0})
    checks.append(probe("DNS", dns_lookup))
    checks.append(probe("Internet HTTP", internet_http))
    state["checks"] = checks
    state["security"] = security_checks()
    state["wifi"] = wifi_status()
    state["services"] = service_checks()
    state["last_check"] = int(time.time())
    healthy = all(c["ok"] for c in checks)
    previously_healthy = state["history"][-1]["healthy"] if state["history"] else None
    state["history"].append({"at": state["last_check"], "healthy": healthy})
    failures = [check for check in checks if not check["ok"]]
    if previously_healthy is not None and previously_healthy != healthy:
        if healthy:
            record_event("info", "connectivity_recovered", "Connectivity recovered", "All gateway, DNS, and internet checks are healthy.")
            notify("Pi Network Guardian: Connectivity recovered")
        else:
            detail = ", ".join(f'{f["name"]}: {f["detail"]}' for f in failures)
            record_event("high", "connectivity_incident", "Connectivity issue detected", detail)
    send_alert(failures)


async def monitor():
    next_device_scan = 0
    next_speed_test = 0
    while True:
        await asyncio.to_thread(perform_check)
        if time.time() >= next_device_scan:
            next_device_scan = time.time() + DEVICE_INTERVAL
            asyncio.create_task(asyncio.to_thread(discover_devices))
        if SPEED_INTERVAL and time.time() >= next_speed_test:
            next_speed_test = time.time() + SPEED_INTERVAL
            asyncio.create_task(asyncio.to_thread(measure_network_speed))
        await asyncio.to_thread(maybe_send_daily_report)
        await asyncio.sleep(INTERVAL)


@asynccontextmanager
async def lifespan(app):
    state["speed"] = await asyncio.to_thread(last_speed_sample)
    task = asyncio.create_task(monitor())
    telegram_task = asyncio.create_task(asyncio.to_thread(telegram_commands)) if TELEGRAM_TOKEN and TELEGRAM_CHAT_ID else None
    yield
    task.cancel()
    if telegram_task:
        telegram_task.cancel()


app = FastAPI(title="Pi Network Guardian", lifespan=lifespan)


@app.get("/")
def dashboard():
    return FileResponse("static/index.html")


@app.get("/api/status")
def status():
    return {**state, "history": list(state["history"]), "events": recent_events(), "interval_seconds": INTERVAL, "device_scan_interval_seconds": DEVICE_INTERVAL, "speed_test_interval_seconds": SPEED_INTERVAL, "webhook_configured": bool(WEBHOOK_URL), "telegram_configured": bool(TELEGRAM_TOKEN and TELEGRAM_CHAT_ID)}


@app.post("/api/check")
async def check_now():
    await asyncio.to_thread(perform_check)
    return {"ok": True, "last_check": state["last_check"]}
