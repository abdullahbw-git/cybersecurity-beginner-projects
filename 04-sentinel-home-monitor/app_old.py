import logging

from threading import Thread, Event as StopEvent

from collectors.network_discovery import (
    discover_local_devices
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
    utc_now
)

from flask import Flask, redirect, render_template, url_for

app = Flask(__name__)

db.init_app(app)

# =====================================
# FICTIONAL DEMONSTRATION DATA
# =====================================

DEMO_DEVICES = [
    {
        "name": "Abdullah-Laptop",
        "ip": "192.0.2.10",
        "type": "Windows Laptop",
        "status": "Observed"
    },
    {
        "name": "Family-Phone",
        "ip": "192.0.2.11",
        "type": "Smartphone",
        "status": "Observed"
    },
    {
        "name": "Smart-TV",
        "ip": "192.0.2.12",
        "type": "Smart TV",
        "status": "Observed"
    },
    {
        "name": "Family-Tablet",
        "ip": "192.0.2.13",
        "type": "Tablet",
        "status": "Observed"
    }
]


DEMO_EVENTS = [
    {
        "title": "New device observation",
        "description": "A previously unseen device appeared in a sample inventory.",
        "status": "REVIEW",
        "badge": "badge-warning",
        "color": "#E5A000"
    },
    {
        "title": "DNS request recorded",
        "description": "A sample client requested example.com.",
        "status": "NORMAL",
        "badge": "badge-success",
        "color": "#249C8A"
    },
    {
        "title": "Repeated login failures",
        "description": "A fictional account generated multiple failed login events.",
        "status": "HIGH",
        "badge": "badge-danger",
        "color": "#C83232"
    },
    {
        "title": "Router snapshot imported",
        "description": "A demonstration device inventory was processed.",
        "status": "INFO",
        "badge": "badge-info",
        "color": "#0876CB"
    }
]


# =====================================
# DASHBOARD STATISTICS
# =====================================

DEMO_STATS = {
    "devices": 4,
    "dns": 1240,
    "auth": 18,
    "alerts": 2
}


# =====================================
# CHART DATA
# =====================================

DEMO_CHART_DATA = {
    "labels": [
        "09:00",
        "10:00",
        "11:00",
        "12:00",
        "13:00",
        "14:00",
        "15:00"
    ],

    "download": [
        12, 18, 15, 28, 22, 35, 30
    ],

    "upload": [
        5, 8, 6, 12, 9, 15, 11
    ],

    "event_labels": [
        "Normal",
        "Review",
        "High"
    ],

    "event_values": [
        14, 3, 1
    ]
}


# =====================================
# DASHBOARD ROUTE
# =====================================

@app.route("/")
def dashboard():

    return render_template(
        "dashboard.html",
        devices=DEMO_DEVICES,
        events=DEMO_EVENTS,
        stats=DEMO_STATS,
        chart_data=DEMO_CHART_DATA
    )


# =====================================
# START LOCAL APPLICATION
# =====================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
@app.route("/devices/discover", methods=["POST"])
def discover_devices():

    try:

        result = discover_local_devices()

        def save_discovered_devices(result):
            ...

        new_count = save_discovered_devices(result)

        message = (
            f"Discovery completed. "
            f"{new_count} new device records added. "
            f"{len(result['devices'])} devices responded."
        )

    except Exception as exc:

        db.session.rollback()

        logging.exception("Local network discovery failed")

        message = f"Discovery failed: {exc}"

    return redirect(
        url_for("devices_page", message=message)
    )