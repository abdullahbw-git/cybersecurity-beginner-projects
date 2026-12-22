
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone

db = SQLAlchemy()


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Device(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    name = db.Column(db.String(120), nullable=False)

    ip = db.Column(db.String(45), nullable=False, index=True)

    mac = db.Column(db.String(32), unique=True, index=True)

    device_type = db.Column(db.String(60), default="Unknown")

    source = db.Column(db.String(60), default="Manual")

    first_seen = db.Column(db.DateTime, default=utc_now)

    last_seen = db.Column(db.DateTime, default=utc_now)

    status = db.Column(db.String(30), default="Observed")


class Event(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    fingerprint = db.Column(db.String(64), unique=True, nullable=False)

    source = db.Column(db.String(60), nullable=False)

    event_type = db.Column(db.String(60), nullable=False)

    occurred_at = db.Column(db.DateTime, default=utc_now, index=True)

    client_ip = db.Column(db.String(45))

    device_name = db.Column(db.String(120))

    domain = db.Column(db.String(255))

    account = db.Column(db.String(120))

    severity = db.Column(db.String(20), default="INFO")

    message = db.Column(db.Text)

    details = db.Column(db.Text)


class TrafficSnapshot(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    device_ip = db.Column(db.String(45), nullable=False)

    device_mac = db.Column(db.String(32))

    received_bytes = db.Column(db.BigInteger, default=0)

    sent_bytes = db.Column(db.BigInteger, default=0)

    captured_at = db.Column(db.DateTime, default=utc_now)


class Alert(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    signature = db.Column(db.String(64), unique=True, nullable=False)

    rule = db.Column(db.String(120), nullable=False)

    title = db.Column(db.String(200), nullable=False)

    description = db.Column(db.Text)

    severity = db.Column(db.String(20), default="LOW")

    source_ip = db.Column(db.String(45))

    status = db.Column(db.String(30), default="New")

    created_at = db.Column(db.DateTime, default=utc_now)

    evidence = db.Column(db.Text)


class Investigation(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    alert_id = db.Column(
        db.Integer,
        db.ForeignKey("alert.id"),
        unique=True,
        nullable=False
    )

    status = db.Column(db.String(30), default="New")

    notes = db.Column(db.Text, default="")

    updated_at = db.Column(db.DateTime, default=utc_now)


class SourceStatus(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    name = db.Column(db.String(80), unique=True, nullable=False)

    status = db.Column(db.String(30), default="Not configured")

    last_success = db.Column(db.DateTime)

    details = db.Column(db.Text)

class DeviceObservation(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    device_id = db.Column(
        db.Integer,
        db.ForeignKey("device.id"),
        nullable=False,
        index=True
    )

    observed_at = db.Column(
        db.DateTime,
        default=utc_now,
        index=True
    )

    ip = db.Column(db.String(45), nullable=False)

    mac = db.Column(db.String(32))

    source = db.Column(db.String(60), nullable=False)

    method = db.Column(db.String(40), nullable=False)

    reachable = db.Column(
        db.Boolean,
        default=True
    )


class ForwardedEventCheckpoint(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bookmark = db.Column(db.LargeBinary, nullable=False)
