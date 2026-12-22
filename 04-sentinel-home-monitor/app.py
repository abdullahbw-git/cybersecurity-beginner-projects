"""SentinelLog local home-network monitoring prototype.

Uses the existing database.py models. Data is collected only from the
local private subnet, approved imports, and an explicitly configured
AdGuard Home instance. The Flask server binds to localhost only.
"""

import csv
import hashlib
import io
import json
import logging
import os
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import requests
from sqlalchemy import URL

from config import DATABASE_PATH, WEF_ENABLED, adguard_settings
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from database import (
    db,
    Device,
    Event,
    TrafficSnapshot,
    Alert,
    Investigation,
    SourceStatus,
    DeviceObservation,
    ForwardedEventCheckpoint,
    utc_now,
)
from collectors.network_discovery import discover_local_devices
from collectors.windows_events import WEF_BATCH_SIZE, read_forwarded_events


# ---------------------------------------------------------------------
# Paths and Flask configuration
# ---------------------------------------------------------------------

DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
app.config["SQLALCHEMY_DATABASE_URI"] = URL.create(
    "sqlite", database=str(DATABASE_PATH)
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)

logging.basicConfig(level=logging.INFO)

DISCOVERY_INTERVAL_SECONDS = 300
DNS_INTERVAL_SECONDS = 60
DETECTION_INTERVAL_SECONDS = 60
WEF_INTERVAL_SECONDS = 30
WEF_SOURCE = "Windows Event Forwarding"
EVTX_SOURCE = "Windows Security Logs"

_worker_stop = threading.Event()
_workers_started = False
_workers_lock = threading.Lock()
_dns_lock = threading.Lock()


# ---------------------------------------------------------------------
# Database initialization
# ---------------------------------------------------------------------

with app.app_context():
    db.create_all()
    for source_name in (
        "Local network discovery",
        "TP-Link Router",
        "TP-Link Traffic Statistics",
        "AdGuard Home",
        EVTX_SOURCE,
        WEF_SOURCE,
    ):
        source = SourceStatus.query.filter_by(name=source_name).first()
        if source is None:
            db.session.add(
                SourceStatus(
                    name=source_name,
                    status="Not configured",
                    details="No successful collection has been recorded yet.",
                )
            )
    db.session.commit()


# ---------------------------------------------------------------------
# Common helpers
# ---------------------------------------------------------------------

def parse_time(value, *, strict=False):
    """Parse an ISO timestamp; store timestamps as naive UTC in SQLite."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except (TypeError, ValueError):
        if strict:
            raise
        return utc_now()


def record_source(name, status, details):
    source = SourceStatus.query.filter_by(name=name).first()
    if source is None:
        source = SourceStatus(name=name)
        db.session.add(source)
    source.status = status
    source.details = str(details)[:4000]
    if status in ("Running", "Imported", "Connected"):
        source.last_success = utc_now()
    db.session.commit()


def valid_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def valid_mac(value):
    import re
    if not value:
        return True
    return bool(re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", value.strip()))


def save_event(
    source,
    event_type,
    occurred_at=None,
    client_ip=None,
    device_name=None,
    domain=None,
    account=None,
    severity="INFO",
    message="",
    details=None,
    *,
    identity_fields=(),
):
    occurred_at = occurred_at or utc_now()
    identity = "|".join(
        [
            source,
            event_type,
            occurred_at.isoformat(),
            client_ip or "",
            domain or "",
            account or "",
            message or "",
            *identity_fields,
        ]
    )
    fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    if Event.query.filter_by(fingerprint=fingerprint).first():
        return False
    db.session.add(
        Event(
            fingerprint=fingerprint,
            source=source,
            event_type=event_type,
            occurred_at=occurred_at,
            client_ip=client_ip,
            device_name=device_name,
            domain=domain,
            account=account,
            severity=severity,
            message=message,
            details=json.dumps(details or {}, default=str),
        )
    )
    return True


def create_alert(rule, title, description, severity, source_ip=None, evidence=None):
    evidence = evidence or []
    signature_text = json.dumps(
        {
            "rule": rule,
            "source_ip": source_ip,
            "evidence": evidence,
        },
        sort_keys=True,
        default=str,
    )
    signature = hashlib.sha256(signature_text.encode("utf-8")).hexdigest()
    existing = Alert.query.filter_by(signature=signature).first()
    if existing:
        return existing

    alert = Alert(
        signature=signature,
        rule=rule,
        title=title,
        description=description,
        severity=severity,
        source_ip=source_ip,
        status="New",
        evidence=json.dumps(evidence, default=str),
    )
    db.session.add(alert)
    db.session.flush()
    db.session.add(Investigation(alert_id=alert.id, status="New", notes=""))
    return alert


def read_uploaded_csv(upload):
    if upload is None or not upload.filename:
        raise ValueError("Choose a CSV file first.")
    if not upload.filename.lower().endswith(".csv"):
        raise ValueError("Only CSV files are accepted here.")
    raw = upload.stream.read(10 * 1024 * 1024 + 1)
    if len(raw) > 10 * 1024 * 1024:
        raise ValueError("The uploaded file exceeds 10 MB.")
    try:
        return io.StringIO(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise ValueError("The CSV must be UTF-8 encoded.") from exc


# ---------------------------------------------------------------------
# Device inventory and observations
# ---------------------------------------------------------------------

def add_or_update_device(name, ip, mac=None, device_type="Unknown", source="Manual"):
    ip = (ip or "").strip()
    mac = (mac or "").strip().upper() or None
    if not valid_ip(ip):
        raise ValueError(f"Invalid IP address: {ip}")
    if mac and not valid_mac(mac):
        raise ValueError(f"Invalid MAC address: {mac}")

    device = None
    if mac:
        device = Device.query.filter_by(mac=mac).first()

    # Only use IP as a fallback identity when a MAC was not supplied.
    # This avoids merging two different devices that reused an address.
    if device is None and not mac:
        device = Device.query.filter_by(ip=ip).first()

    is_new = device is None
    now = utc_now()
    if is_new:
        device = Device(
            name=(name or "Unidentified device")[:120],
            ip=ip,
            mac=mac,
            device_type=(device_type or "Unknown")[:60],
            source=source,
            first_seen=now,
            last_seen=now,
            status="Observed",
        )
        db.session.add(device)
        db.session.flush()
    else:
        if name:
            # Preserve a user-assigned friendly name unless it is still generic.
            if device.name == "Unidentified device" or source == "Manual":
                device.name = name[:120]
        device.ip = ip
        if mac and not device.mac:
            device.mac = mac
        if device.device_type in (None, "Unknown") and device_type:
            device.device_type = device_type[:60]
        device.last_seen = now
        device.source = source
        device.status = "Observed"

    return device, is_new


def save_discovered_devices(result):
    newly_observed = 0
    observation_count = 0

    for item in result.get("devices", []):
        ip = item.get("ip")
        mac = item.get("mac")
        is_self = bool(item.get("is_self"))
        if not valid_ip(ip):
            continue

        device, is_new = add_or_update_device(
            name="SentinelLog Monitor" if is_self else None,
            ip=ip,
            mac=mac,
            device_type="Monitoring computer" if is_self else "Unknown",
            source="Local network discovery",
        )

        if is_new and not is_self:
            create_alert(
                rule="NEW_DEVICE_OBSERVED",
                title="New device observed",
                description=(
                    "A device not previously present in the inventory "
                    "responded to local network discovery. This is an "
                    "observation, not proof of unauthorized access."
                ),
                severity="LOW",
                source_ip=ip,
                evidence=[{"device_id": device.id, "ip": ip, "mac": mac}],
            )
            newly_observed += 1

        db.session.add(
            DeviceObservation(
                device_id=device.id,
                ip=ip,
                mac=mac,
                source="Local network discovery",
                method="ICMP and ARP",
                reachable=True,
            )
        )
        observation_count += 1

    db.session.commit()
    record_source(
        "Local network discovery",
        "Running",
        f"Subnet: {result.get('network', 'unknown')}; "
        f"{observation_count} responding devices observed; "
        f"{newly_observed} new inventory records.",
    )
    return newly_observed, observation_count


@app.route("/devices")
def devices_page():
    devices = Device.query.order_by(Device.last_seen.desc()).all()
    rows = [
        {
            "id": d.id,
            "name": d.name,
            "ip": d.ip,
            "mac": d.mac or "Unavailable",
            "device_type": d.device_type or "Unknown",
            "status": d.status or "Observed",
            "last_seen": d.last_seen,
        }
        for d in devices
    ]
    return render_template(
        "section.html",
        page_title="Device Inventory",
        page_description="Devices observed by local discovery and authorized imports.",
        kind="devices",
        columns=[
            ("name", "DEVICE NAME"),
            ("ip", "IP ADDRESS"),
            ("mac", "MAC ADDRESS"),
            ("device_type", "TYPE"),
            ("status", "STATUS"),
            ("last_seen", "LAST OBSERVED"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/devices/discover", methods=["POST"])
def discover_devices():
    try:
        result = discover_local_devices()
        new_count, observed_count = save_discovered_devices(result)
        message = (
            f"Discovery finished on {result['network']}: "
            f"{observed_count} responding observations; "
            f"{new_count} new devices. Devices that do not respond "
            "may not appear in this discovery method."
        )
    except Exception as exc:
        db.session.rollback()
        app.logger.exception("Local discovery failed")
        try:
            record_source("Local network discovery", "Error", str(exc))
        except Exception:
            db.session.rollback()
        message = f"Discovery failed: {exc}"
    return redirect(url_for("devices_page", message=message))


@app.route("/devices/add", methods=["POST"])
def add_device():
    try:
        device, _ = add_or_update_device(
            request.form.get("name"),
            request.form.get("ip"),
            request.form.get("mac"),
            request.form.get("device_type", "Unknown"),
            "Manual",
        )
        db.session.add(
            DeviceObservation(
                device_id=device.id,
                ip=device.ip,
                mac=device.mac,
                source="Manual",
                method="Manual entry",
                reachable=False,
            )
        )
        db.session.commit()
        message = "Device saved. Manual entry does not verify reachability."
    except Exception as exc:
        db.session.rollback()
        message = str(exc)
    return redirect(url_for("devices_page", message=message))


@app.route("/devices/<int:device_id>/label", methods=["POST"])
def label_device(device_id):
    device = db.get_or_404(Device, device_id)
    name = (request.form.get("name") or "").strip()
    if not name or len(name) > 120:
        abort(400)
    device.name = name
    device.status = "Known"
    db.session.commit()
    return redirect(url_for("devices_page", message="Device label updated."))


@app.route("/devices/<int:device_id>/history")
def device_history(device_id):
    device = db.get_or_404(Device, device_id)
    observations = DeviceObservation.query.filter_by(device_id=device.id).order_by(
        DeviceObservation.observed_at.desc()
    ).limit(500).all()
    return render_template(
        "device_history.html",
        device=device,
        observations=observations,
    )


@app.route("/import/router", methods=["POST"])
def import_router():
    try:
        content = read_uploaded_csv(request.files.get("file"))
        reader = csv.DictReader(content)
        if not reader.fieldnames or "ip" not in reader.fieldnames:
            raise ValueError("CSV must include an ip column.")
        count = 0
        for row in reader:
            device, _ = add_or_update_device(
                row.get("name"), row.get("ip"), row.get("mac"),
                row.get("device_type", "Unknown"), "TP-Link snapshot"
            )
            db.session.add(
                DeviceObservation(
                    device_id=device.id,
                    ip=device.ip,
                    mac=device.mac,
                    source="TP-Link router snapshot",
                    method="CSV snapshot import",
                    reachable=False,
                )
            )
            count += 1
        if count == 0:
            raise ValueError("No device rows were found.")
        db.session.commit()
        record_source(
            "TP-Link Router", "Imported",
            f"{count} device observations imported from a router snapshot."
        )
        message = f"Imported {count} router device observations."
    except Exception as exc:
        db.session.rollback()
        message = f"Router import failed: {exc}"
    return redirect(url_for("devices_page", message=message))


# ---------------------------------------------------------------------
# DNS / AdGuard Home integration
# ---------------------------------------------------------------------

class AdGuardNotConfigured(ValueError):
    """Raised when the DNS collector has no complete configuration."""


def sync_adguard():
    base_url, username, password = adguard_settings()
    if not (base_url and username and password):
        raise AdGuardNotConfigured(
            "Set ADGUARD_URL, ADGUARD_USER and ADGUARD_PASSWORD in .env, then restart SentinelLog."
        )

    address = urlsplit(base_url)
    if (address.scheme not in ("http", "https") or not address.hostname
            or address.username is not None or address.query or address.fragment):
        raise ValueError("ADGUARD_URL must be the AdGuard Home web interface address.")

    # Manual and timed imports share this lock so both cannot insert the same page.
    with _dns_lock:
        try:
            return import_adguard_log(base_url, (username, password))
        except Exception:
            db.session.rollback()
            raise


def import_adguard_log(base_url, auth):
    latest = Event.query.filter_by(source="AdGuard Home", event_type="dns_query").order_by(
        Event.occurred_at.desc()
    ).first()
    cutoff = latest.occurred_at if latest else None
    imported = 0
    cursor = None
    pages = 0
    page_limit = 20

    for _ in range(page_limit):
        params = {"limit": 500}
        if cursor:
            params["older_than"] = cursor

        response = requests.get(
            base_url + "/control/querylog",
            params=params,
            auth=auth,
            timeout=(5, 10),
            allow_redirects=False,
        )
        if response.status_code in (401, 403):
            raise ValueError("AdGuard Home rejected the credentials in .env.")
        if response.status_code != 200:
            raise ValueError(
                f"The AdGuard Home query log returned HTTP {response.status_code}. "
                "Check the configured web interface address."
            )
        payload = response.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise ValueError("AdGuard Home returned an unexpected query log format.")

        pages += 1
        reached_cutoff = False
        for item in payload["data"]:
            if not isinstance(item, dict):
                continue
            try:
                occurred_at = parse_time(item.get("time"), strict=True)
            except (TypeError, ValueError):
                continue
            if cutoff and occurred_at < cutoff:
                reached_cutoff = True
                continue

            question = item.get("question")
            if not isinstance(question, dict):
                continue
            domain = question.get("name") or question.get("host")
            if not isinstance(domain, str):
                continue
            domain = domain.strip().lower().rstrip(".")[:255]
            if not domain:
                continue
            client = item.get("client")
            if isinstance(client, dict):
                client = client.get("ip")
            client_ip = client.strip() if isinstance(client, str) and valid_ip(client) else None
            matched = Device.query.filter_by(ip=client_ip).first() if client_ip else None
            changed = save_event(
                source="AdGuard Home",
                event_type="dns_query",
                occurred_at=occurred_at,
                client_ip=client_ip,
                device_name=matched.name if matched else None,
                domain=domain,
                severity="INFO",
                message="DNS query observed; this does not prove a website was opened.",
                details=item,
            )
            if changed:
                imported += 1

        oldest = payload.get("oldest")
        if not cutoff or reached_cutoff or not payload["data"] or not oldest or oldest == cursor:
            break
        cursor = oldest
    details = f"{imported} new DNS queries imported across {pages} query-log page(s)."
    if pages == page_limit and cutoff and not reached_cutoff and oldest:
        details += " The catch-up limit was reached. Older queries may have been skipped."
    record_source("AdGuard Home", "Connected", details)
    return imported


@app.route("/dns")
def dns_page():
    records = Event.query.filter_by(event_type="dns_query").order_by(
        Event.occurred_at.desc()
    ).limit(500).all()
    rows = [
        {
            "occurred_at": e.occurred_at,
            "device_name": e.device_name or "Unmapped client",
            "client_ip": e.client_ip or "Unknown",
            "domain": e.domain or "Unknown",
            "source": e.source,
        }
        for e in records
    ]
    return render_template(
        "section.html",
        page_title="DNS Activity",
        page_description="Domain lookup records from the configured resolver.",
        kind="dns",
        columns=[
            ("occurred_at", "TIME"), ("device_name", "DEVICE"),
            ("client_ip", "CLIENT IP"), ("domain", "DOMAIN"),
            ("source", "SOURCE"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/dns/sync", methods=["POST"])
def dns_sync():
    try:
        count = sync_adguard()
        message = f"{count} new DNS records imported."
    except AdGuardNotConfigured as exc:
        record_source("AdGuard Home", "Not configured", str(exc))
        message = str(exc)
    except Exception as exc:
        db.session.rollback()
        app.logger.exception("AdGuard synchronization failed")
        try:
            record_source("AdGuard Home", "Error", str(exc))
        except Exception:
            db.session.rollback()
        message = f"DNS synchronization failed: {exc}"
    return redirect(url_for("dns_page", message=message))


# ---------------------------------------------------------------------
# Windows EVTX authentication import
# ---------------------------------------------------------------------

def save_windows_security_event(root, source):
    namespace = "{*}"
    system = root.find(f"{namespace}System")
    if system is None:
        return False
    event_id = system.findtext(f"{namespace}EventID")
    if event_id not in {"4624", "4625"}:
        return False

    computer = system.findtext(f"{namespace}Computer") or "Unknown"
    time_node = system.find(f"{namespace}TimeCreated")
    timestamp = time_node.get("SystemTime") if time_node is not None else None
    values = {
        element.get("Name"): element.text
        for element in root.findall(f"{namespace}EventData/{namespace}Data")
    }
    ip = values.get("IpAddress")
    if not ip or ip in ("-", "::1", "127.0.0.1") or not valid_ip(ip):
        ip = None

    identity_fields = ()
    if source == WEF_SOURCE:
        provider = system.find(f"{namespace}Provider")
        if provider is None or provider.get("Name") != "Microsoft-Windows-Security-Auditing":
            return False
        record_id = system.findtext(f"{namespace}EventRecordID") or ""
        identity_fields = (computer, record_id, timestamp or "")

    return save_event(
        source=source,
        event_type="auth_success" if event_id == "4624" else "auth_failure",
        occurred_at=parse_time(timestamp, strict=source == WEF_SOURCE),
        client_ip=ip,
        device_name=computer,
        account=values.get("TargetUserName") or "Unknown",
        severity="INFO" if event_id == "4624" else "WARNING",
        message=f"Windows Security Event {event_id}",
        details={
            "event_id": int(event_id),
            "logon_type": values.get("LogonType"),
            "workstation": values.get("WorkstationName"),
            "target_domain": values.get("TargetDomainName"),
        },
        identity_fields=identity_fields,
    )


def import_evtx(file_path):
    try:
        from Evtx import Evtx
    except ImportError as exc:
        raise ValueError("python-evtx is not installed in this environment.") from exc

    imported = 0
    with Evtx.Evtx(str(file_path)) as log:
        for record in log.records():
            try:
                if save_windows_security_event(ET.fromstring(record.xml()), EVTX_SOURCE):
                    imported += 1
            except (ET.ParseError, ValueError, TypeError):
                continue

    record_source(
        EVTX_SOURCE, "Imported",
        f"{imported} new authentication events imported from an EVTX file."
    )
    return imported


def sync_forwarded_events():
    checkpoint = db.session.get(ForwardedEventCheckpoint, 1)
    records, bookmark = read_forwarded_events(checkpoint.bookmark if checkpoint else None)
    imported = skipped = 0
    for record in records:
        try:
            imported += int(save_windows_security_event(record, WEF_SOURCE))
        except (ValueError, TypeError):
            skipped += 1

    if bookmark is not None:
        if checkpoint is None:
            checkpoint = ForwardedEventCheckpoint(id=1)
            db.session.add(checkpoint)
        checkpoint.bookmark = bookmark

    details = f"Read {len(records)} forwarded events. Imported {imported} new authentication events."
    if skipped:
        details += f" Skipped {skipped} records with invalid timestamps."
    # record_source commits the events and the bookmark together.
    record_source(WEF_SOURCE, "Running", details)
    return len(records)


@app.route("/authentication")
def authentication_page():
    records = Event.query.filter(
        Event.event_type.in_(["auth_success", "auth_failure"])
    ).order_by(Event.occurred_at.desc()).limit(500).all()
    rows = [
        {
            "occurred_at": e.occurred_at,
            "event_type": e.event_type,
            "device_name": e.device_name or "Unknown",
            "account": e.account or "Unknown",
            "client_ip": e.client_ip or "Not supplied",
            "message": e.message,
            "source": e.source,
        }
        for e in records
    ]
    return render_template(
        "section.html",
        page_title="Authentication Monitor",
        page_description="Windows sign-in events from forwarding and EVTX imports.",
        kind="authentication",
        wef_enabled=WEF_ENABLED,
        columns=[
            ("occurred_at", "TIME"), ("event_type", "EVENT"),
            ("device_name", "COMPUTER"), ("account", "ACCOUNT"),
            ("client_ip", "SOURCE IP"), ("source", "COLLECTION"), ("message", "DETAILS"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/authentication/import", methods=["POST"])
def authentication_import():
    upload = request.files.get("file")
    if upload is None or not upload.filename.lower().endswith(".evtx"):
        return redirect(url_for("authentication_page", message="Choose an EVTX file."))
    raw = upload.stream.read(10 * 1024 * 1024 + 1)
    if len(raw) > 10 * 1024 * 1024:
        return redirect(url_for("authentication_page", message="EVTX file exceeds 10 MB."))

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as temp:
            temp.write(raw)
            temporary_path = temp.name
        count = import_evtx(temporary_path)
        message = f"{count} new authentication records imported."
    except Exception as exc:
        db.session.rollback()
        app.logger.exception("EVTX import failed")
        message = f"EVTX import failed: {exc}"
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)
    return redirect(url_for("authentication_page", message=message))


# ---------------------------------------------------------------------
# Traffic snapshots: only import fields actually available from source
# ---------------------------------------------------------------------

@app.route("/traffic")
def traffic_page():
    records = TrafficSnapshot.query.order_by(
        TrafficSnapshot.captured_at.desc()
    ).limit(500).all()
    rows = [
        {
            "device_ip": r.device_ip,
            "device_mac": r.device_mac or "Unknown",
            "received_bytes": r.received_bytes,
            "sent_bytes": r.sent_bytes,
            "captured_at": r.captured_at,
        }
        for r in records
    ]
    return render_template(
        "section.html",
        page_title="Traffic Analytics",
        page_description=(
            "Traffic snapshots with separate received/sent byte values. "
            "Use this importer only when your source actually supplies both."
        ),
        kind="traffic",
        columns=[
            ("device_ip", "DEVICE IP"), ("device_mac", "MAC"),
            ("received_bytes", "RECEIVED BYTES"),
            ("sent_bytes", "SENT BYTES"), ("captured_at", "CAPTURED"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/traffic/import", methods=["POST"])
def traffic_import():
    try:
        reader = csv.DictReader(read_uploaded_csv(request.files.get("file")))
        required = {"ip", "received_bytes", "sent_bytes"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError(
                "CSV needs ip, received_bytes and sent_bytes. "
                "Do not use this format for a router page that only provides total bytes."
            )
        count = 0
        for row in reader:
            ip = (row.get("ip") or "").strip()
            if not valid_ip(ip):
                continue
            received = int(row["received_bytes"])
            sent = int(row["sent_bytes"])
            if received < 0 or sent < 0:
                raise ValueError("Traffic counters cannot be negative.")
            db.session.add(
                TrafficSnapshot(
                    device_ip=ip,
                    device_mac=row.get("mac") or None,
                    received_bytes=received,
                    sent_bytes=sent,
                    captured_at=parse_time(row.get("timestamp")),
                )
            )
            count += 1
        if count == 0:
            raise ValueError("No valid traffic rows found.")
        db.session.commit()
        record_source(
            "TP-Link Traffic Statistics", "Imported",
            f"{count} traffic snapshots imported. Confirm that the source really supplied directional byte counters."
        )
        message = f"Imported {count} traffic snapshots."
    except Exception as exc:
        db.session.rollback()
        message = f"Traffic import failed: {exc}"
    return redirect(url_for("traffic_page", message=message))


# ---------------------------------------------------------------------
# Detection engine and alerts
# ---------------------------------------------------------------------

def run_detections():
    now = utc_now()
    cutoff = now - timedelta(minutes=10)
    failures = Event.query.filter(
        Event.event_type == "auth_failure",
        Event.occurred_at >= cutoff,
        Event.client_ip.isnot(None),
        Event.account.isnot(None),
    ).all()

    grouped = {}
    for event in failures:
        grouped.setdefault((event.client_ip, event.account, event.device_name), []).append(event)

    for (ip, account, computer), events in grouped.items():
        if len(events) >= 5:
            create_alert(
                rule="REPEATED_LOGIN_FAILURES",
                title="Repeated authentication failures",
                description=(
                    f"{len(events)} failed logon records for account "
                    f"{account} on {computer or 'an unknown computer'} from {ip} within ten minutes. "
                    "Review the source records."
                ),
                severity="HIGH",
                source_ip=ip,
                evidence=[event.id for event in events],
            )

    successes = Event.query.filter(
        Event.event_type == "auth_success",
        Event.occurred_at >= now - timedelta(minutes=15),
        Event.client_ip.isnot(None),
        Event.account.isnot(None),
    ).all()

    for success in successes:
        earlier = Event.query.filter(
            Event.event_type == "auth_failure",
            Event.client_ip == success.client_ip,
            Event.account == success.account,
            Event.device_name == success.device_name,
            Event.occurred_at >= success.occurred_at - timedelta(minutes=15),
            Event.occurred_at < success.occurred_at,
        ).all()
        if earlier:
            create_alert(
                rule="FAILURE_THEN_SUCCESS",
                title="Failed logons followed by success",
                description=(
                    f"Earlier failed logons were followed by a successful "
                    f"logon for account {success.account}. This needs review, "
                    "but does not by itself prove compromise."
                ),
                severity="HIGH",
                source_ip=success.client_ip,
                evidence=[event.id for event in earlier] + [success.id],
            )

    indicators = [
        item.strip().lower().rstrip(".")
        for item in os.getenv("SUSPICIOUS_DOMAINS", "").split(",")
        if item.strip()
    ]
    if indicators:
        dns_events = Event.query.filter_by(event_type="dns_query").order_by(
            Event.id.desc()
        ).limit(1000).all()
        for event in dns_events:
            domain = (event.domain or "").lower().rstrip(".")
            if any(domain == item or domain.endswith("." + item) for item in indicators):
                create_alert(
                    rule="CONFIGURED_DOMAIN_INDICATOR",
                    title="Configured domain indicator observed",
                    description=f"DNS query for {domain} matched a locally configured indicator.",
                    severity="MEDIUM",
                    source_ip=event.client_ip,
                    evidence=[event.id],
                )

    db.session.commit()


@app.route("/alerts")
def alerts_page():
    run_detections()
    records = Alert.query.order_by(Alert.created_at.desc()).all()
    rows = [
        {
            "id": a.id,
            "created_at": a.created_at,
            "title": a.title,
            "rule": a.rule,
            "severity": a.severity,
            "source_ip": a.source_ip or "Unknown",
            "status": a.status,
            "evidence": a.evidence,
        }
        for a in records
    ]
    return render_template(
        "section.html",
        page_title="Security Alerts",
        page_description="Explainable alerts generated from recorded events.",
        kind="alerts",
        columns=[
            ("created_at", "TIME"), ("title", "ALERT"),
            ("rule", "RULE"), ("severity", "SEVERITY"),
            ("source_ip", "SOURCE IP"), ("status", "STATUS"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_alert(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    status = request.form.get("status")
    if status not in {"New", "Investigating", "Resolved"}:
        abort(400)
    alert.status = status
    case = Investigation.query.filter_by(alert_id=alert.id).first()
    if case is None:
        case = Investigation(alert_id=alert.id)
        db.session.add(case)
    case.status = status
    case.notes = (request.form.get("notes") or "")[:5000]
    case.updated_at = utc_now()
    db.session.commit()
    return redirect(url_for("alerts_page", message="Alert status updated."))


# ---------------------------------------------------------------------
# Investigations, source status, network map and reports
# ---------------------------------------------------------------------

@app.route("/investigations")
def investigations_page():
    cases = Investigation.query.order_by(Investigation.updated_at.desc()).all()
    rows = []
    for case in cases:
        alert = db.session.get(Alert, case.alert_id)
        if alert:
            rows.append(
                {
                    "alert": alert.title,
                    "severity": alert.severity,
                    "status": case.status,
                    "notes": case.notes,
                    "updated": case.updated_at,
                }
            )
    return render_template(
        "section.html",
        page_title="Investigation Center",
        page_description="Review alert cases and analyst notes.",
        kind="investigations",
        columns=[
            ("alert", "INVESTIGATION"), ("severity", "SEVERITY"),
            ("status", "STATUS"), ("notes", "NOTES"),
            ("updated", "UPDATED"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/sources")
def sources_page():
    records = SourceStatus.query.order_by(SourceStatus.name).all()
    rows = [
        {
            "name": s.name,
            "status": s.status,
            "last_success": s.last_success or "Never",
            "details": s.details or "No details",
        }
        for s in records
    ]
    return render_template(
        "section.html",
        page_title="Data Sources",
        page_description="Availability and last successful collection for each source.",
        kind="sources",
        columns=[
            ("name", "SOURCE"), ("status", "STATUS"),
            ("last_success", "LAST SUCCESS"), ("details", "DETAILS"),
        ],
        rows=rows,
        message=request.args.get("message"),
    )


@app.route("/network-map")
def network_map():
    devices = Device.query.order_by(Device.name).all()
    return render_template("network_map.html", devices=devices)


def csv_response(filename, headers, rows):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerows(rows)
    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/reports")
def reports_page():
    return render_template(
        "section.html",
        page_title="Reports Center",
        page_description="Export recorded device, event and alert information.",
        kind="reports",
        columns=[("report", "REPORT"), ("format", "FORMAT")],
        rows=[
            {"report": "Recorded events", "format": "CSV / JSON"},
            {"report": "Security alerts", "format": "CSV / JSON"},
            {"report": "Device inventory", "format": "CSV"},
        ],
        message=request.args.get("message"),
    )


@app.route("/reports/events.csv")
def export_events_csv():
    records = Event.query.order_by(Event.occurred_at.desc()).all()
    return csv_response(
        "sentinellog-events.csv",
        ["Time", "Source", "Type", "Client IP", "Device", "Domain", "Account", "Severity", "Message"],
        [[e.occurred_at, e.source, e.event_type, e.client_ip, e.device_name,
          e.domain, e.account, e.severity, e.message] for e in records],
    )


@app.route("/reports/events.json")
def export_events_json():
    records = Event.query.order_by(Event.occurred_at.desc()).all()
    return jsonify([
        {
            "id": e.id, "time": e.occurred_at.isoformat(), "source": e.source,
            "type": e.event_type, "client_ip": e.client_ip,
            "device": e.device_name, "domain": e.domain,
            "account": e.account, "severity": e.severity,
            "message": e.message,
        }
        for e in records
    ])


@app.route("/reports/alerts.csv")
def export_alerts_csv():
    records = Alert.query.order_by(Alert.created_at.desc()).all()
    return csv_response(
        "sentinellog-alerts.csv",
        ["Time", "Rule", "Title", "Severity", "Source IP", "Status", "Evidence"],
        [[a.created_at, a.rule, a.title, a.severity, a.source_ip, a.status, a.evidence]
         for a in records],
    )


@app.route("/reports/alerts.json")
def export_alerts_json():
    records = Alert.query.order_by(Alert.created_at.desc()).all()
    return jsonify([
        {
            "id": a.id, "rule": a.rule, "title": a.title,
            "severity": a.severity, "source_ip": a.source_ip,
            "status": a.status, "created_at": a.created_at.isoformat(),
            "evidence": json.loads(a.evidence or "[]"),
        }
        for a in records
    ])


@app.route("/reports/devices.csv")
def export_devices_csv():
    records = Device.query.order_by(Device.name).all()
    return csv_response(
        "sentinellog-devices.csv",
        ["Name", "IP", "MAC", "Type", "Source", "First Seen", "Last Seen", "Status"],
        [[d.name, d.ip, d.mac, d.device_type, d.source, d.first_seen,
          d.last_seen, d.status] for d in records],
    )


# ---------------------------------------------------------------------
# Dashboard: database values only; no fake metrics
# ---------------------------------------------------------------------

@app.route("/")
def dashboard():
    devices = Device.query.order_by(Device.last_seen.desc()).limit(8).all()
    events = Event.query.order_by(Event.occurred_at.desc()).limit(8).all()

    days = [(utc_now() - timedelta(days=i)).date() for i in reversed(range(7))]
    dns_counts = []
    for day in days:
        start = datetime.combine(day, datetime.min.time())
        end = start + timedelta(days=1)
        dns_counts.append(
            Event.query.filter(
                Event.event_type == "dns_query",
                Event.occurred_at >= start,
                Event.occurred_at < end,
            ).count()
        )

    return render_template(
        "dashboard.html",
        stats={
            "devices": Device.query.count(),
            "dns": Event.query.filter_by(event_type="dns_query").count(),
            "auth": Event.query.filter(
                Event.event_type.in_(["auth_success", "auth_failure"])
            ).count(),
            "alerts": Alert.query.filter(Alert.status != "Resolved").count(),
        },
        devices=devices,
        events=events,
        chart_data={
            "labels": [day.strftime("%d %b") for day in days],
            "dns": dns_counts,
        },
    )


# ---------------------------------------------------------------------
# Background workers
# ---------------------------------------------------------------------

def discovery_worker():
    """Run a local discovery check immediately, then every five minutes."""
    while not _worker_stop.is_set():
        try:
            with app.app_context():
                result = discover_local_devices()
                new_count, seen_count = save_discovered_devices(result)
                app.logger.info(
                    "Discovery on %s: %s observations, %s new devices",
                    result.get("network"), seen_count, new_count
                )
        except Exception as exc:
            app.logger.exception("Automatic local discovery failed")
            try:
                with app.app_context():
                    record_source("Local network discovery", "Error", str(exc))
            except Exception:
                app.logger.exception("Could not update discovery source status")
        finally:
            # Flask-SQLAlchemy removes the scoped session at app-context exit.
            pass
        if _worker_stop.wait(DISCOVERY_INTERVAL_SECONDS):
            break


def dns_sync_worker():
    while not _worker_stop.is_set():
        with app.app_context():
            try:
                sync_adguard()
            except AdGuardNotConfigured:
                pass
            except Exception as exc:
                db.session.rollback()
                app.logger.exception("Automatic AdGuard synchronization failed")
                try:
                    record_source("AdGuard Home", "Error", str(exc))
                except Exception:
                    db.session.rollback()
        if _worker_stop.wait(DNS_INTERVAL_SECONDS):
            break


def forwarded_events_worker():
    while not _worker_stop.is_set():
        delay = WEF_INTERVAL_SECONDS
        with app.app_context():
            try:
                if sync_forwarded_events() == WEF_BATCH_SIZE:
                    delay = 1
            except Exception as exc:
                db.session.rollback()
                app.logger.exception("Windows Event Forwarding collection failed")
                try:
                    record_source(WEF_SOURCE, "Error", str(exc))
                except Exception:
                    db.session.rollback()
        if _worker_stop.wait(delay):
            break


def detection_worker():
    while not _worker_stop.wait(DETECTION_INTERVAL_SECONDS):
        with app.app_context():
            try:
                run_detections()
            except Exception:
                db.session.rollback()
                app.logger.exception("Automatic detection run failed")


def start_background_workers():
    global _workers_started
    with _workers_lock:
        if _workers_started:
            return
        _workers_started = True

    workers = [
        (discovery_worker, "SentinelLog-Discovery"),
        (dns_sync_worker, "SentinelLog-DNS"),
        (detection_worker, "SentinelLog-Detection"),
    ]
    if WEF_ENABLED:
        workers.append((forwarded_events_worker, "SentinelLog-WindowsEvents"))

    for target, name in workers:
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()


# ---------------------------------------------------------------------
# Local-only server startup
# ---------------------------------------------------------------------

if __name__ == "__main__":
    start_background_workers()
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False,
    )
