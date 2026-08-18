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
SPEED_INTERVAL = max(0, int(os.getenv("SPEED_TEST_INTERVAL_SECONDS", "3600")))
SPEED_BYTES = min(max(1_000_000, int(os.getenv("SPEED_TEST_BYTES", "5000000"))), 25_000_000)
SPEED_URL = os.getenv("SPEED_TEST_URL", "https://speed.cloudflare.com/__down")
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
DB_PATH = "/data/guardian.db"
state = {"last_check": None, "checks": [], "security": [], "history": deque(maxlen=100), "devices": [], "speed": None, "alerted": {}}


def database():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, level TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS speed_samples (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, mbps REAL NOT NULL, bytes INTEGER NOT NULL, duration_ms INTEGER NOT NULL)")
    return conn


def record_event(level, kind, title, detail):
    now = int(time.time())
    with database() as conn:
        conn.execute("INSERT INTO events(at, level, kind, title, detail) VALUES (?, ?, ?, ?, ?)", (now, level, kind, title, detail))
        conn.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 500)")


def recent_events():
    with database() as conn:
        rows = conn.execute("SELECT at, level, kind, title, detail FROM events ORDER BY id DESC LIMIT 100").fetchall()
    return [{"at": r[0], "level": r[1], "kind": r[2], "title": r[3], "detail": r[4]} for r in rows]


def measure_download_speed():
    separator = "&" if "?" in SPEED_URL else "?"
    request = urllib.request.Request(f"{SPEED_URL}{separator}bytes={SPEED_BYTES}", headers={"User-Agent": "PiNetworkGuardian/1.0"})
    started = time.monotonic()
    received = 0
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            while chunk := response.read(64 * 1024):
                received += len(chunk)
        seconds = time.monotonic() - started
        if received < 1 or seconds <= 0:
            return
        sample = {"at": int(time.time()), "mbps": round(received * 8 / seconds / 1_000_000, 1), "bytes": received, "duration_ms": round(seconds * 1000)}
        with database() as conn:
            conn.execute("INSERT INTO speed_samples(at, mbps, bytes, duration_ms) VALUES (?, ?, ?, ?)", (sample["at"], sample["mbps"], sample["bytes"], sample["duration_ms"]))
            conn.execute("DELETE FROM speed_samples WHERE id NOT IN (SELECT id FROM speed_samples ORDER BY id DESC LIMIT 500)")
        state["speed"] = sample
    except urllib.error.URLError:
        return


def last_speed_sample():
    with database() as conn:
        row = conn.execute("SELECT at, mbps, bytes, duration_ms FROM speed_samples ORDER BY id DESC LIMIT 1").fetchone()
    return {"at": row[0], "mbps": row[1], "bytes": row[2], "duration_ms": row[3]} if row else None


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


def send_telegram(text):
    if TELEGRAM_TOKEN and TELEGRAM_CHAT_ID:
        telegram_request("sendMessage", {"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=8)


def notify(text, data=None):
    send_webhook(text, data)
    send_telegram(text)


def status_message():
    if not state["last_check"]:
        return "Pi Network Guardian is starting its first check."
    failures = [c for c in state["checks"] if not c["ok"]]
    if failures:
        return "Network attention required:\n" + "\n".join(f"• {c['name']}: {c['detail']}" for c in failures)
    message = f"Network healthy ✓\nLast check: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(state['last_check']))}\nDevices known: {len(state['devices'])}"
    if state["speed"]:
        message += f"\nDownload sample: {state['speed']['mbps']} Mbps"
    return message


def devices_message():
    devices = state["devices"][:20]
    if not devices:
        return "No devices observed yet. The passive inventory will populate from the Pi's ARP table."
    return "Known network devices:\n" + "\n".join(f"• {d['ip']} — {d['mac']}" for d in devices)


def incidents_message():
    events = recent_events()[:10]
    if not events:
        return "No incidents have been recorded."
    return "Recent incidents:\n" + "\n".join(f"• {time.strftime('%m-%d %H:%M', time.localtime(e['at']))} — {e['title']}" for e in events)


def telegram_commands():
    """Long-poll Telegram; no public inbound port or webhook is required."""
    offset = None
    while True:
        result = telegram_request("getUpdates", {"offset": offset, "timeout": 20, "allowed_updates": ["message"]}, timeout=30)
        if not result or not result.get("ok"):
            time.sleep(5)
            continue
        for update in result.get("result", []):
            offset = update.get("update_id", 0) + 1
            message = update.get("message", {})
            chat_id = str(message.get("chat", {}).get("id", ""))
            if not TELEGRAM_CHAT_ID or chat_id != TELEGRAM_CHAT_ID:
                continue
            command = message.get("text", "").strip().split("@", 1)[0].lower()
            if command == "/status":
                send_telegram(status_message())
            elif command == "/devices":
                send_telegram(devices_message())
            elif command in ("/incidents", "/timeline"):
                send_telegram(incidents_message())
            elif command in ("/help", "/start"):
                send_telegram("Pi Network Guardian commands:\n/status — connectivity health\n/devices — observed LAN devices\n/incidents — recent outage and security events")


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
        rows = conn.execute("SELECT mac, ip, first_seen, last_seen FROM devices ORDER BY last_seen DESC").fetchall()
    state["devices"] = [{"mac": r[0], "ip": r[1], "first_seen": r[2], "last_seen": r[3]} for r in rows]
    for device in new:
        title = "New device observed on your network"
        detail = f'{device["ip"]} ({device["mac"]}) via {device["interface"]}'
        record_event("medium", "new_device", title, detail)
        notify(f"Pi Network Guardian: {title} — {detail}", device)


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
            asyncio.create_task(asyncio.to_thread(measure_download_speed))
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
