"""Regression checks for the native bookmark and forwarded-event imports."""

import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from collectors import windows_events


def security_event(computer, event_id=4625, record_id=123):
    event = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-Security-Auditing")
    ET.SubElement(system, "EventID").text = str(event_id)
    ET.SubElement(system, "TimeCreated", SystemTime="2026-01-01T00:00:00.1234567Z")
    ET.SubElement(system, "Computer").text = computer
    ET.SubElement(system, "EventRecordID").text = str(record_id)
    data = ET.SubElement(event, "EventData")
    ET.SubElement(data, "Data", Name="TargetUserName").text = "test-user"
    ET.SubElement(data, "Data", Name="IpAddress").text = "192.0.2.12"
    return ET.fromstring(ET.tostring(event))


class ForwardingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        with patch.dict(os.environ, {"DATABASE_PATH": str(Path(cls.directory.name) / "test.db")}):
            import app
        cls.monitor = app
        cls.addClassCleanup(cls.dispose_database)

    @classmethod
    def dispose_database(cls):
        with cls.monitor.app.app_context():
            cls.monitor.db.engine.dispose()

    def test_checkpoint_and_deduplication(self):
        a = self.monitor
        model = a.ForwardedEventCheckpoint
        second = security_event("workstation-2")
        batches = [
            ([security_event("workstation-1"), second], b"first"),
            ([second, security_event("workstation-2", 4624, 124)], b"second"),
            ([], None),
        ]
        with a.app.app_context(), patch("app.read_forwarded_events", side_effect=batches) as read:
            a.sync_forwarded_events()
            self.assertEqual(a.db.session.get(model, 1).bookmark, b"first")

            with patch("app.record_source", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    a.sync_forwarded_events()
                a.db.session.rollback()
            self.assertEqual(a.db.session.get(model, 1).bookmark, b"first")
            self.assertEqual(a.Event.query.count(), 2)

            read.side_effect = batches[1:]
            a.sync_forwarded_events()
            a.sync_forwarded_events()
            self.assertEqual([call.args[0] for call in read.call_args_list], [
                None, b"first", b"first", b"second",
            ])
            self.assertEqual(a.Event.query.count(), 3)
            self.assertEqual(a.db.session.get(model, 1).bookmark, b"second")

        with a.app.test_client() as client:
            response = client.get("/authentication")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"workstation-2", response.data)
            self.assertIn(b"Windows Event Forwarding", response.data)
            self.assertIn(b"Running", client.get("/sources").data)


@unittest.skipUnless(sys.platform == "win32", "requires Windows Event Log")
class NativeBookmarkTests(unittest.TestCase):
    def test_read_and_resume(self):
        with patch.object(windows_events, "WEF_BATCH_SIZE", 2):
            initial, bookmark = windows_events.read_forwarded_events(
                None, channel="Application", query="*",
            )
            resumed, next_bookmark = windows_events.read_forwarded_events(
                bookmark, channel="Application", query="*",
            )
        self.assertEqual(len(initial), 2)
        self.assertEqual(len(resumed), 2)
        self.assertNotEqual(bookmark, next_bookmark)
        previous_ids = {event.findtext("{*}System/{*}EventRecordID") for event in initial}
        next_ids = {event.findtext("{*}System/{*}EventRecordID") for event in resumed}
        self.assertNotIn(None, previous_ids | next_ids)
        self.assertFalse(previous_ids & next_ids)

    def test_empty_query(self):
        self.assertEqual(
            windows_events.read_forwarded_events(
                None, channel="Application", query="*[System[EventID=65536]]",
            ),
            ([], None),
        )
