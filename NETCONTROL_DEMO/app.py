from flask import Flask, render_template, jsonify, request
import subprocess
import json
import time
import sqlite3
import os
import re
import threading
from functools import wraps
from datetime import datetime, timedelta
from urllib.request import Request, urlopen
from urllib.parse import urlencode

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "netcontrol.db")
HOTSPOT_ADAPTER = None

previous_traffic = None
traffic_history = []
MAX_TRAFFIC_POINTS = 60


def get_hotspot_adapter_name():
    """Find the active Microsoft Wi-Fi Direct virtual adapter used by Mobile Hotspot."""
    command = [
        "powershell.exe", "-NoProfile", "-Command",
        "Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*' -and $_.Status -eq 'Up' } | Select-Object -First 1 -ExpandProperty Name"
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Unable to detect the Windows hotspot adapter.")
    name = result.stdout.strip()
    if not name:
        raise RuntimeError("Windows Mobile Hotspot adapter is not active.")
    return name

# Serialize database-writing request paths within this Flask process.
DB_WRITE_LOCK = threading.RLock()

def serialized_db_write(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        with DB_WRITE_LOCK:
            return func(*args, **kwargs)
    return wrapper


# =============================
# DATABASE
# =============================

def get_db():
    conn = sqlite3.connect(DATABASE, timeout=30)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS guests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guest_name TEXT NOT NULL,
            device_name TEXT,
            mac_address TEXT,
            access_code TEXT UNIQUE NOT NULL,
            start_time TEXT NOT NULL,
            expiry_time TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_name TEXT NOT NULL,
            mac_address TEXT,
            device_type TEXT,
            notes TEXT,
            registered_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS traffic_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            download_mbps REAL NOT NULL,
            upload_mbps REAL NOT NULL,
            duration_seconds REAL NOT NULL,
            download_mb REAL NOT NULL,
            upload_mb REAL NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS device_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac_address TEXT NOT NULL,
            device_name TEXT,
            ip_address TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Connected'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'Info',
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active',
            resolved_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS device_seen (
            mac_address TEXT PRIMARY KEY,
            device_name TEXT,
            ip_address TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        )
    """)

    # Migration for existing device tables
    columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(devices)")
    }

    if "device_type" not in columns:
        conn.execute("ALTER TABLE devices ADD COLUMN device_type TEXT")

    if "notes" not in columns:
        conn.execute("ALTER TABLE devices ADD COLUMN notes TEXT")

    if "registered_at" not in columns:
        conn.execute("ALTER TABLE devices ADD COLUMN registered_at TEXT")

    conn.commit()
    conn.close()


init_db()


# =============================
# SETTINGS
# =============================

DEFAULT_SETTINGS = {
    "download_alert_threshold": "50",
    "upload_alert_threshold": "20",
    "alert_enabled": "true",
    "refresh_interval": "5",
    "history_days": "30"
}


def get_settings():
    conn = get_db()

    stored = {
        row["setting_key"]: row["setting_value"]
        for row in conn.execute("SELECT * FROM settings")
    }

    conn.close()

    result = DEFAULT_SETTINGS.copy()
    result.update(stored)

    return result


@serialized_db_write
def save_settings(values):
    conn = get_db()

    for key, value in values.items():
        conn.execute("""
            INSERT INTO settings(setting_key, setting_value)
            VALUES (?, ?)
            ON CONFLICT(setting_key)
            DO UPDATE SET setting_value = excluded.setting_value
        """, (key, str(value)))

    conn.commit()
    conn.close()


# =============================
# DASHBOARD
# =============================

@app.route("/")
def home():
    return render_template("index.html")


# =============================
# NETWORK INFORMATION
# =============================

@app.route("/api/network-info")
def network_info():
    try:
        command = [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            "Get-NetAdapter | Select-Object Name,InterfaceDescription,"
            "Status,MacAddress | ConvertTo-Json"
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return jsonify({"error": result.stderr}), 500

        data = json.loads(result.stdout) if result.stdout.strip() else []

        if isinstance(data, dict):
            data = [data]

        return jsonify(data)

    except Exception as error:
        return jsonify({"error": str(error)}), 500


# =============================
# HOTSPOT CLIENT DETECTION
# =============================

def get_hotspot_clients():
    """Read Windows Mobile Hotspot clients, hostnames, and IPs.

    Uses the WinRT tethering client HostNames first, then neighbor-table IP
    matching and reverse DNS as a best-effort fallback for clients such as Macs.
    """
    script = r"""
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows, ContentType=WindowsRuntime]
    $null = [Windows.Networking.Connectivity.NetworkInformation, Windows, ContentType=WindowsRuntime]

    $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
    if ($null -eq $profile) { throw "No Internet connection profile found." }
    $manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
    $tetheringClients = $manager.GetTetheringClients()

    $adapter = Get-NetAdapter | Where-Object {
        $_.Name -like 'Local Area Connection*' -and
        $_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*'
    } | Select-Object -First 1
    $neighbors = @()
    if ($adapter) {
        $neighbors = Get-NetNeighbor -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    }

    $result = @()
    foreach ($client in $tetheringClients) {
        $hosts = @()
        foreach ($hostEntry in $client.HostNames) {
            $raw = ''; $canonical = ''; $display = ''; $type = ''
            try { $raw = [string]$hostEntry.RawName } catch {}
            try { $canonical = [string]$hostEntry.CanonicalName } catch {}
            try { $display = [string]$hostEntry.DisplayName } catch {}
            try { $type = [string]$hostEntry.Type } catch {}
            if ($raw -or $canonical -or $display) {
                $hosts += [PSCustomObject]@{ raw=$raw; canonical=$canonical; display=$display; type=$type }
            }
        }

        $mac = ([string]$client.MacAddress).Replace('-', ':').ToLower()
        $ip = ''
        foreach ($neighbor in $neighbors) {
            $neighborMac = ([string]$neighbor.LinkLayerAddress).Replace('-', ':').ToLower()
            if ($neighborMac -eq $mac -and $neighbor.IPAddress -match '^\d{1,3}(\.\d{1,3}){3}$') {
                $ip = [string]$neighbor.IPAddress
                break
            }
        }

        # Use IPv4 HostName entries if neighbor matching did not return an IP.
        if (-not $ip) {
            foreach ($host in $hosts) {
                $candidate = [string]$host.raw
                if (-not $candidate) { $candidate = [string]$host.canonical }
                if (-not $candidate) { $candidate = [string]$host.display }
                if ($candidate -match '^\d{1,3}(\.\d{1,3}){3}$') { $ip = $candidate; break }
            }
        }

        # Best-effort reverse DNS fallback, useful when a client does not
        # expose a useful name in its WinRT HostNames collection.
        $reverseName = ''
        if ($ip) {
            try {
                $dnsEntry = [System.Net.Dns]::GetHostEntry($ip)
                if ($dnsEntry -and $dnsEntry.HostName -and $dnsEntry.HostName -ne $ip) {
                    $reverseName = [string]$dnsEntry.HostName
                }
            } catch {}
        }

        $result += [PSCustomObject]@{ mac_address=$mac; hostnames=$hosts; ip_address=$ip; reverse_name=$reverseName }
    }
    ConvertTo-Json -InputObject $result -Compress -Depth 6
    """

    command = [
        "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-Command", script
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "PowerShell hotspot detection failed")
    output = result.stdout.strip()
    if not output:
        return []
    data = json.loads(output)
    if isinstance(data, dict):
        data = [data]

    clients = []
    for item in data:
        hosts = item.get("hostnames", []) or []
        if isinstance(hosts, dict):
            hosts = [hosts]
        device_name = ""
        ip_address = str(item.get("ip_address", "") or "").strip()

        for host in hosts:
            if isinstance(host, str):
                candidate = host.strip(); host_type = ""
            elif isinstance(host, dict):
                host_type = str(host.get("type", "") or "")
                candidate = str(host.get("raw", "") or host.get("canonical", "") or host.get("display", "")).strip()
            else:
                continue
            if not candidate:
                continue
            is_ip = candidate.count(".") == 3 and all(part.isdigit() for part in candidate.split("."))
            if is_ip or "Ipv4" in host_type or "Ipv6" in host_type:
                if not ip_address and is_ip:
                    ip_address = candidate
            elif not device_name:
                # Strip DNS trailing dot, but preserve hostname as supplied.
                device_name = candidate.rstrip(".")

        # Prefer WinRT hostname; reverse DNS is only a fallback.
        if not device_name:
            device_name = str(item.get("reverse_name", "") or "").strip().rstrip(".")

        clients.append({
            "mac_address": item.get("mac_address", ""),
            "device_name": device_name,
            "ip_address": ip_address
        })
    return clients


# =============================
# ALERT HELPERS
# =============================

@serialized_db_write
def resolve_monitoring_alert(message):
    """Resolve a monitoring alert only after the corresponding check succeeds."""
    conn = get_db()
    conn.execute("""UPDATE alerts SET status='Resolved', resolved_at=?
                  WHERE category='Monitoring' AND message=? AND status='Active'""",
                 (datetime.now().isoformat(timespec="seconds"), message))
    conn.commit()
    conn.close()


@serialized_db_write
def create_alert(category, message, severity="Warning", cooldown_minutes=10):
    conn = get_db()
    try:
        cutoff = (datetime.now() - timedelta(minutes=cooldown_minutes)).isoformat(timespec="seconds")
        recent = conn.execute(
            "SELECT id FROM alerts WHERE category=? AND message=? "
            "AND created_at>=? AND status='Active'",
            (category, message, cutoff)
        ).fetchone()
        if not recent:
            conn.execute(
                "INSERT INTO alerts(category,severity,message,created_at,status) "
                "VALUES(?,?,?,?, 'Active')",
                (category, severity, message, datetime.now().isoformat(timespec="seconds"))
            )
            conn.execute(
                "DELETE FROM alerts WHERE id NOT IN "
                "(SELECT id FROM alerts ORDER BY id DESC LIMIT 30)"
            )
            conn.commit()
    finally:
        conn.close()


@app.route("/api/alerts")
def alerts_api():
    conn=get_db()
    rows=conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 30").fetchall()
    active=conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Active'").fetchone()[0]
    conn.close()
    return jsonify({"alerts":[dict(r) for r in rows],"active_count":active})


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
@serialized_db_write
def resolve_alert(alert_id):
    # Monitoring alerts are system-managed and cannot be manually resolved.
    conn = get_db()
    cur = conn.execute(
        "UPDATE alerts SET status='Resolved', resolved_at=? "
        "WHERE id=? AND status='Active' AND category!='Monitoring'",
        (datetime.now().isoformat(timespec="seconds"), alert_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"success": cur.rowcount > 0})


@app.route("/api/alerts/clear", methods=["POST"])
@serialized_db_write
def clear_alerts():
    # Resolve-all intentionally excludes Monitoring alerts.
    conn = get_db()
    cur = conn.execute(
        "UPDATE alerts SET status='Resolved', resolved_at=? "
        "WHERE status='Active' AND category!='Monitoring'",
        (datetime.now().isoformat(timespec="seconds"),)
    )
    count = cur.rowcount
    conn.commit()
    conn.close()
    return jsonify({"success": True, "resolved_count": count, "excluded": "Monitoring"})


# =============================
# CONNECTED DEVICES
# =============================

@app.route("/api/connected-devices")
@serialized_db_write
def connected_devices():
    try:
        clients=get_hotspot_clients()
        now=datetime.now().isoformat(timespec="seconds")
        conn=get_db()
        registered=conn.execute("SELECT * FROM devices WHERE mac_address IS NOT NULL").fetchall()
        reg_map={r["mac_address"].lower():dict(r) for r in registered}
        output=[]
        new_device_alerts=[]
        current_macs=set()
        for client in clients:
            mac=client.get("mac_address","").strip()
            if not mac: continue
            key=mac.lower(); current_macs.add(key); saved=reg_map.get(key)
            detected_name=client.get("device_name") or "Unknown Device"
            ip=client.get("ip_address") or ""
            seen=conn.execute("SELECT * FROM device_seen WHERE LOWER(mac_address)=LOWER(?)",(mac,)).fetchone()
            if not seen:
                conn.execute("INSERT INTO device_seen(mac_address,device_name,ip_address,first_seen,last_seen) VALUES(?,?,?,?,?)",
                             (mac,detected_name,ip,now,now))
                new_device_alerts.append(f"New device detected: {detected_name} ({mac})")
            else:
                conn.execute("UPDATE device_seen SET device_name=?,ip_address=?,last_seen=? WHERE LOWER(mac_address)=LOWER(?)",
                             (detected_name,ip,now,mac))
            session=conn.execute("SELECT * FROM device_sessions WHERE LOWER(mac_address)=LOWER(?) AND status='Connected' ORDER BY id DESC LIMIT 1",(mac,)).fetchone()
            if not session:
                conn.execute("INSERT INTO device_sessions(mac_address,device_name,ip_address,first_seen,last_seen,status) VALUES(?,?,?,?,?,'Connected')",
                             (mac,detected_name,ip,now,now))
            else:
                conn.execute("UPDATE device_sessions SET device_name=?,ip_address=?,last_seen=? WHERE id=?",
                             (detected_name,ip,now,session["id"]))
            output.append({"mac_address":mac,"detected_device_name":detected_name,"ip_address":ip,
                           "label":saved["device_name"] if saved else "",
                           "device_type":saved["device_type"] if saved else "",
                           "notes":saved["notes"] if saved else "", "registered":saved is not None,"status":"Connected",
                           "first_seen":seen["first_seen"] if seen else now,"last_seen":now})
        # Resolve active New Device alerts for MAC addresses no longer connected.
        active_new_alerts=conn.execute("SELECT id,message FROM alerts WHERE category='New Device' AND status='Active'").fetchall()
        for alert in active_new_alerts:
            match=__import__('re').search(r'\(([0-9a-fA-F:]{17})\)', alert["message"])
            if match and match.group(1).lower() not in current_macs:
                conn.execute("UPDATE alerts SET status='Resolved', resolved_at=? WHERE id=?",
                             (now, alert["id"]))

        # Mark active sessions for clients no longer detected as disconnected (snapshot-based).
        active=conn.execute("SELECT id,mac_address FROM device_sessions WHERE status='Connected'").fetchall()
        for session in active:
            if session["mac_address"].lower() not in current_macs:
                conn.execute("UPDATE device_sessions SET status='Disconnected' WHERE id=?",(session["id"],))
        conn.execute("DELETE FROM device_sessions WHERE id NOT IN (SELECT id FROM device_sessions ORDER BY id DESC LIMIT 30)")
        conn.commit(); conn.close()
        resolve_monitoring_alert("Connected-device monitoring is unavailable.")
        for message in new_device_alerts:
            create_alert("New Device",message,"Info",60)
        cleanup_conn = get_db()
        cleanup_conn.execute("DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY id DESC LIMIT 30)")
        cleanup_conn.commit()
        cleanup_conn.close()
        return jsonify({"success":True,"connected_count":len(output),"devices":output,"timestamp":now})
    except Exception as error:
        create_alert("Monitoring", "Connected-device monitoring is unavailable.", "Warning", 10)
        return jsonify({"success":False,"error":str(error),"connected_count":0,"devices":[]}),500


@app.route("/api/device-history")
def device_history_api():
    mac=request.args.get("mac","").strip()
    conn=get_db()
    if mac:
        rows=conn.execute("SELECT * FROM device_sessions WHERE LOWER(mac_address)=LOWER(?) ORDER BY id DESC LIMIT 30",(mac,)).fetchall()
    else:
        rows=conn.execute("SELECT * FROM device_sessions ORDER BY id DESC LIMIT 30").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# =============================
# REGISTERED DEVICES
# =============================

@app.route("/api/devices")
def get_devices():
    conn = get_db()

    devices = conn.execute("""
        SELECT d.id, d.mac_address, d.device_type, d.notes, d.registered_at,
               d.device_name AS label,
               COALESCE(ds.device_name, 'Unknown Device') AS detected_device_name,
               COALESCE(ds.ip_address, '') AS ip_address,
               ds.first_seen, ds.last_seen
        FROM devices d
        LEFT JOIN device_seen ds ON LOWER(ds.mac_address) = LOWER(d.mac_address)
        ORDER BY d.id DESC
    """).fetchall()

    conn.close()

    return jsonify([dict(device) for device in devices])


# =============================
# SAVE DEVICE LABEL
# =============================

@app.route("/api/connected-devices/label", methods=["POST"])
@serialized_db_write
def save_device_label():
    data = request.get_json() or {}

    mac = data.get("mac_address", "").strip()
    label = data.get("label", "").strip()
    device_type = data.get("device_type", "").strip()
    notes = data.get("notes", "").strip()

    if not mac or not label:
        return jsonify({
            "success": False,
            "error": "MAC address and label are required."
        }), 400

    conn = get_db()

    existing = conn.execute("""
        SELECT id FROM devices
        WHERE LOWER(mac_address) = LOWER(?)
    """, (mac,)).fetchone()

    if existing:
        conn.execute("""
            UPDATE devices
            SET device_name = ?,
                device_type = ?,
                notes = ?
            WHERE LOWER(mac_address) = LOWER(?)
        """, (label, device_type, notes, mac))

    else:
        conn.execute("""
            INSERT INTO devices(
                device_name,
                mac_address,
                device_type,
                notes,
                registered_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            label,
            mac,
            device_type,
            notes,
            datetime.now().isoformat(timespec="seconds")
        ))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Device saved."
    })


# =============================
# DELETE DEVICE RECORD
# =============================

@app.route("/api/devices/<path:identifier>", methods=["DELETE"])
@serialized_db_write
def delete_device(identifier):
    conn = get_db()

    cursor = conn.execute("""
        DELETE FROM devices
        WHERE CAST(id AS TEXT) = ?
    """, (identifier,))

    if cursor.rowcount == 0:
        cursor = conn.execute("""
            DELETE FROM devices
            WHERE LOWER(mac_address) = LOWER(?)
        """, (identifier,))

    affected = cursor.rowcount

    conn.commit()
    conn.close()

    if affected == 0:
        return jsonify({
            "success": False,
            "error": "Device not found."
        }), 404

    return jsonify({"success": True})


# =============================
# LIVE TRAFFIC
# =============================

@app.route("/api/traffic")
@serialized_db_write
def get_traffic():
    global previous_traffic, traffic_history

    try:
        adapter_name = get_hotspot_adapter_name()
        command = [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f'Get-NetAdapterStatistics -Name "{adapter_name}" | '
            'Select-Object Name,ReceivedBytes,SentBytes | ConvertTo-Json'
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "Traffic adapter statistics unavailable")

        if not result.stdout.strip():
            raise RuntimeError("Traffic adapter statistics returned no data")

        data = json.loads(result.stdout)
        if isinstance(data, list):
            data = data[0] if data else {}
        if not data or "ReceivedBytes" not in data or "SentBytes" not in data:
            raise RuntimeError("No traffic counters returned for the hotspot adapter.")

        current_received = int(data["ReceivedBytes"])
        current_sent = int(data["SentBytes"])
        current_time = time.time()

        download_speed = 0.0
        upload_speed = 0.0
        elapsed = 0.0

        if previous_traffic is not None:
            old_received, old_sent, old_time = previous_traffic

            elapsed = current_time - old_time

            if elapsed > 0:
                # Hotspot adapter traffic direction is estimated.
                # Sent/received are interpreted from the hotspot adapter perspective.
                download_speed = max(
                    0,
                    (current_sent - old_sent) * 8 / elapsed / 1_000_000
                )

                upload_speed = max(
                    0,
                    (current_received - old_received) * 8 / elapsed / 1_000_000
                )

        previous_traffic = (
            current_received,
            current_sent,
            current_time
        )

        download_mb = download_speed * elapsed / 8
        upload_mb = upload_speed * elapsed / 8

        sample = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "download_mbps": round(download_speed, 3),
            "upload_mbps": round(upload_speed, 3)
        }

        traffic_history.append(sample)

        if len(traffic_history) > MAX_TRAFFIC_POINTS:
            traffic_history.pop(0)

        if elapsed > 0:
            conn = get_db()

            conn.execute("""
                INSERT INTO traffic_samples(
                    timestamp,
                    download_mbps,
                    upload_mbps,
                    duration_seconds,
                    download_mb,
                    upload_mb
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                sample["timestamp"],
                round(download_speed, 3),
                round(upload_speed, 3),
                round(elapsed, 3),
                round(download_mb, 6),
                round(upload_mb, 6)
            ))

            conn.commit()
            conn.close()

        settings = get_settings()

        alerts = []

        now_iso = datetime.now().isoformat(timespec="seconds")
        conn = get_db()
        try:
            if settings.get("alert_enabled", "true") == "true":
                download_threshold = float(settings.get("download_alert_threshold", 50))
                upload_threshold = float(settings.get("upload_alert_threshold", 20))
                directions = [("download", download_speed, download_threshold),
                              ("upload", upload_speed, upload_threshold)]

                for direction, speed, threshold in directions:
                    message = f"Network {direction} traffic exceeded {threshold:g} Mbps."
                    if speed >= threshold:
                        alerts.append(message)
                        cutoff = (datetime.now() - timedelta(minutes=10)).isoformat(timespec="seconds")
                        recent = conn.execute(
                            "SELECT id FROM alerts WHERE category=? AND message=? "
                            "AND created_at>=? AND status='Active'",
                            ("Traffic Threshold", message, cutoff)
                        ).fetchone()
                        if not recent:
                            conn.execute(
                                "INSERT INTO alerts(category,severity,message,created_at,status) "
                                "VALUES(?,?,?,?, 'Active')",
                                ("Traffic Threshold", "Warning", message, now_iso)
                            )
                    else:
                        prefix = f"Network {direction} traffic exceeded "
                        conn.execute(
                            "UPDATE alerts SET status='Resolved', resolved_at=? "
                            "WHERE category='Traffic Threshold' AND status='Active' "
                            "AND message LIKE ?",
                            (now_iso, prefix + "%")
                        )
            else:
                conn.execute(
                    "UPDATE alerts SET status='Resolved', resolved_at=? "
                    "WHERE category='Traffic Threshold' AND status='Active'",
                    (now_iso,)
                )

            conn.execute(
                "DELETE FROM alerts WHERE id NOT IN "
                "(SELECT id FROM alerts ORDER BY id DESC LIMIT 30)"
            )
            conn.commit()
        finally:
            conn.close()

        # Resolve the stale monitoring warning once traffic sampling succeeds again.
        resolve_monitoring_alert("Network traffic monitoring is unavailable.")

        return jsonify({
            "download": sample["download_mbps"],
            "upload": sample["upload_mbps"],
            "download_mbps": sample["download_mbps"],
            "upload_mbps": sample["upload_mbps"],
            "received_bytes": current_received,
            "sent_bytes": current_sent,
            "adapter": HOTSPOT_ADAPTER,
            "timestamp": sample["timestamp"],
            "alerts": alerts
        })

    except Exception as error:
        create_alert("Monitoring", "Network traffic monitoring is unavailable.", "Warning", 10)
        return jsonify({"error": str(error), "monitoring_status":"Unavailable"}), 500


@app.route("/api/traffic-history")
def traffic_history_api():
    conn = get_db()
    rows = conn.execute("SELECT timestamp, download_mbps, upload_mbps "
                        "FROM traffic_samples ORDER BY id DESC LIMIT ?",
                        (MAX_TRAFFIC_POINTS,)).fetchall()
    conn.close()
    return jsonify([dict(row) for row in reversed(rows)])


# =============================
# ANALYTICS
# =============================

@app.route("/api/analytics")
def analytics():
    conn = get_db()

    now = datetime.now()
    today = now.date()
    week_start = today - timedelta(days=6)

    today_start = datetime.combine(
        today, datetime.min.time()
    ).isoformat()

    week_start_time = datetime.combine(
        week_start, datetime.min.time()
    ).isoformat()

    def aggregate(start_time):
        return conn.execute("""
            SELECT
                COALESCE(SUM(download_mb),0) AS download_mb,
                COALESCE(SUM(upload_mb),0) AS upload_mb,
                COALESCE(MAX(download_mbps),0) AS peak_download,
                COALESCE(MAX(upload_mbps),0) AS peak_upload,
                COUNT(*) AS sample_count
            FROM traffic_samples
            WHERE timestamp >= ?
        """, (start_time,)).fetchone()

    today_data = aggregate(today_start)
    week_data = aggregate(week_start_time)

    daily_rows = conn.execute("""
        SELECT
            substr(timestamp,1,10) AS date,
            SUM(download_mb) AS download_mb,
            SUM(upload_mb) AS upload_mb,
            MAX(download_mbps) AS peak_download,
            MAX(upload_mbps) AS peak_upload,
            COUNT(*) AS sample_count
        FROM traffic_samples
        WHERE timestamp >= ?
        GROUP BY substr(timestamp,1,10)
        ORDER BY date ASC
    """, (week_start_time,)).fetchall()

    peaks = conn.execute("""
        SELECT
            COALESCE(MAX(download_mbps),0) AS download_peak,
            COALESCE(MAX(upload_mbps),0) AS upload_peak
        FROM traffic_samples
    """).fetchone()

    conn.close()

    history = []

    for row in daily_rows:
        history.append({
            "date": row["date"],
            "download_mb": round(row["download_mb"] or 0, 3),
            "upload_mb": round(row["upload_mb"] or 0, 3),
            "peak_download_mbps": round(row["peak_download"] or 0, 3),
            "peak_upload_mbps": round(row["peak_upload"] or 0, 3),
            "peak_speed": round(max(
                row["peak_download"] or 0,
                row["peak_upload"] or 0
            ), 3),
            "sample_count": row["sample_count"]
        })

    def format_period(row):
        return {
            "download_mb": round(row["download_mb"], 3),
            "upload_mb": round(row["upload_mb"], 3),
            "total_mb": round(
                row["download_mb"] + row["upload_mb"], 3
            ),
            "peak_download_mbps": round(row["peak_download"], 3),
            "peak_upload_mbps": round(row["peak_upload"], 3),
            "peak_speed": round(max(
                row["peak_download"], row["peak_upload"]
            ), 3),
            "sample_count": row["sample_count"]
        }

    return jsonify({
        "today": format_period(today_data),
        "week": format_period(week_data),
        "daily_history": history,
        "all_time_peak": round(max(
            peaks["download_peak"],
            peaks["upload_peak"]
        ), 3),
        "all_time_download_peak": round(
            peaks["download_peak"], 3
        ),
        "all_time_upload_peak": round(
            peaks["upload_peak"], 3
        )
    })


@app.route("/api/system-status")
def system_status_api():
    try:
        command=["powershell.exe","-NoProfile","-Command","Get-NetAdapter | Select-Object Name,Status | ConvertTo-Json"]
        result=subprocess.run(command,capture_output=True,text=True,timeout=10)
        if result.returncode!=0: raise RuntimeError(result.stderr.strip())
        data=json.loads(result.stdout) if result.stdout.strip() else []
        if isinstance(data,dict): data=[data]
        adapters=[dict(item) for item in data]
        resolve_monitoring_alert("System status check is unavailable.")
        return jsonify({"status":"Available","adapters":adapters,"checked_at":datetime.now().isoformat(timespec="seconds")})
    except Exception as error:
        create_alert("Monitoring","System status check is unavailable.","Warning",10)
        return jsonify({"status":"Unavailable","error":str(error),"checked_at":datetime.now().isoformat(timespec="seconds")}),500


# =============================
# SETTINGS API
# =============================

@app.route("/api/settings", methods=["GET"])
def settings_api():
    return jsonify(get_settings())


@app.route("/api/settings", methods=["POST"])
@serialized_db_write
def save_settings_api():
    data = request.get_json() or {}

    try:
        download_threshold = float(
            data.get("download_alert_threshold", 50)
        )
        upload_threshold = float(
            data.get("upload_alert_threshold", 20)
        )
        refresh_interval = int(data.get("refresh_interval", 5))
        history_days = int(data.get("history_days", 30))

        if download_threshold < 0 or upload_threshold < 0:
            raise ValueError("Threshold cannot be negative.")

        if refresh_interval < 1 or refresh_interval > 60:
            raise ValueError("Refresh interval must be 1–60 seconds.")
        if history_days < 7 or history_days > 365:
            raise ValueError("History retention must be 7–365 days.")

        save_settings({
            "download_alert_threshold": download_threshold,
            "upload_alert_threshold": upload_threshold,
            "alert_enabled": str(
                data.get("alert_enabled", True)).lower(),
            "refresh_interval": refresh_interval,
            "history_days": history_days
        })

        # Retention cleanup applies to traffic samples only. Device and alert records remain.
        cutoff = (datetime.now() - timedelta(days=history_days)).isoformat()
        conn = get_db()
        conn.execute("DELETE FROM traffic_samples WHERE timestamp < ?", (cutoff,))
        conn.commit(); conn.close()

        return jsonify({
            "success": True,
            "settings": get_settings()
        })

    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400





# =============================
# LOCAL SETTINGS HELPERS
# =============================

def read_app_setting(key):
    conn = get_db()
    row = conn.execute("SELECT setting_value FROM settings WHERE setting_key=?", (key,)).fetchone()
    conn.close()
    return row["setting_value"] if row else None

def write_app_setting(key, value):
    conn = get_db()
    conn.execute(
        "INSERT INTO settings(setting_key, setting_value) VALUES(?, ?) "
        "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value",
        (key, value)
    )
    conn.commit()
    conn.close()


# =============================
# NEXTDNS LOGS INTEGRATION
# =============================

NEXTDNS_PROFILE_DEFAULT = "aa3671"
NEXTDNS_CONFIG_FILE = os.path.join(BASE_DIR, "nextdns.local.json")

def load_nextdns_config():
    """Read the private, laptop-local NextDNS configuration file."""
    try:
        with open(NEXTDNS_CONFIG_FILE, "r", encoding="utf-8") as config_file:
            data = json.load(config_file)
        return {
            "profile_id": str(data.get("profile_id") or NEXTDNS_PROFILE_DEFAULT).strip(),
            "api_key": str(data.get("api_key") or "").strip()
        }
    except (OSError, ValueError, TypeError):
        return {"profile_id": NEXTDNS_PROFILE_DEFAULT, "api_key": ""}

def nextdns_request(path, params=None, timeout=20):
    config = load_nextdns_config()
    api_key = config["api_key"]
    if not api_key:
        raise RuntimeError("NextDNS local configuration is missing.")
    url = "https://api.nextdns.io" + path
    if params:
        url += "?" + urlencode(params)
    req = Request(url, headers={
        "X-Api-Key": api_key,
        "Accept": "application/json",
        "User-Agent": "NETCONTROL/1.0"
    })
    try:
        with urlopen(req, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body else {}
    except Exception as exc:
        raise RuntimeError(f"Unable to connect to NextDNS ({type(exc).__name__}).") from None

@app.route("/api/nextdns/config", methods=["GET"])
def nextdns_config():
    config = load_nextdns_config()
    return jsonify({
        "profile_id": config["profile_id"],
        "configured": bool(config["api_key"])
    })

@app.route("/api/nextdns/test", methods=["POST"])
def nextdns_test():
    try:
        profile = load_nextdns_config()["profile_id"]
        result = nextdns_request(f"/profiles/{profile}")
        data = result.get("data", result)
        return jsonify({
            "success": True,
            "profile_id": profile,
            "profile_name": data.get("name", profile) if isinstance(data, dict) else profile,
            "message": "NextDNS API authentication and profile access verified."
        })
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 502

@app.route("/api/nextdns/logs")
def nextdns_logs():
    try:
        profile = load_nextdns_config()["profile_id"]
        params = {
            "from": request.args.get("from", "-24h"),
            "sort": "desc",
            "limit": str(min(max(int(request.args.get("limit", "100")), 10), 1000)),
            "raw": request.args.get("raw", "1")
        }
        for key in ("to", "cursor", "device", "status", "search"):
            value = request.args.get(key)
            if value:
                params[key] = value
        result = nextdns_request(f"/profiles/{profile}/logs", params=params)
        logs = result.get("data", []) if isinstance(result, dict) else []
        if not isinstance(logs, list):
            logs = []
        normalized = []
        for item in logs:
            if not isinstance(item, dict):
                continue
            device = item.get("device") or {}
            reasons = item.get("reasons") or []
            normalized.append({
                "timestamp": item.get("timestamp"),
                "domain": item.get("domain") or "",
                "root": item.get("root") or "",
                "status": item.get("status") or "default",
                "device_name": device.get("name") or item.get("client") or "Unidentified",
                "device_id": device.get("id") or "",
                "device_model": device.get("model") or "",
                "client_ip": item.get("clientIp") or "",
                "protocol": item.get("protocol") or "",
                "encrypted": bool(item.get("encrypted")),
                "tracker": item.get("tracker") or "",
                "reasons": [r.get("name") or r.get("id") or "" for r in reasons if isinstance(r, dict)]
            })
        counts = {"blocked": 0, "allowed": 0, "default": 0, "other": 0}
        domains = {}
        devices = {}
        for item in normalized:
            status = item["status"].lower()
            if status in counts:
                counts[status] += 1
            else:
                counts["other"] += 1
            domains[item["domain"]] = domains.get(item["domain"], 0) + 1
            devices[item["device_name"]] = devices.get(item["device_name"], 0) + 1
        total = len(normalized)
        return jsonify({
            "success": True, "profile_id": profile, "logs": normalized,
            "summary": {
                "total": total, "blocked": counts["blocked"],
                "allowed": counts["allowed"], "default": counts["default"],
                "other": counts["other"],
                "blocked_percent": round(counts["blocked"] * 100 / total, 1) if total else 0,
                "top_domains": sorted(domains.items(), key=lambda x: x[1], reverse=True)[:8],
                "devices": sorted(devices.items(), key=lambda x: x[1], reverse=True)[:8]
            },
            "meta": result.get("meta", {}) if isinstance(result, dict) else {}
        })
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 502


# =============================
# RUN
# =============================

if __name__ == "__main__":
    app.run(debug=False, use_reloader=False)