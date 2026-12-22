"""Read a bounded batch and its bookmark from the local Windows event log."""

import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


WEF_BATCH_SIZE = 200
SECURITY_QUERY = (
    "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] "
    "and (EventID=4624 or EventID=4625)]]"
)


def decode_output(output):
    # wevtutil's Unicode mode writes UTF-16LE. Some diagnostics can be UTF-8.
    encoding = "utf-16-le" if output.startswith(b"\xff\xfe") or b"\x00" in output[:128] else "utf-8-sig"
    return output.decode(encoding, errors="replace").lstrip("\ufeff").strip()


def read_forwarded_events(bookmark, *, channel="ForwardedEvents", query=SECURITY_QUERY):
    if sys.platform != "win32":
        raise RuntimeError("Windows Event Forwarding must run on the Windows collector.")

    executable = Path(os.environ["SystemRoot"]) / "System32" / "wevtutil.exe"
    with tempfile.TemporaryDirectory(prefix="sentinel-wef-") as directory:
        previous = Path(directory) / "previous.xml"
        updated = Path(directory) / "updated.xml"
        command = [
            str(executable), "qe", channel, f"/q:{query}", "/rd:false",
            "/f:xml", "/e:Events", "/uni:true", f"/c:{WEF_BATCH_SIZE}",
            f"/sbm:{updated}",
        ]
        if bookmark is not None:
            previous.write_bytes(bookmark)
            command.append(f"/bm:{previous}")

        result = subprocess.run(
            command,
            capture_output=True,
            timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode:
            detail = decode_output(result.stderr)
            raise RuntimeError(f"Cannot read {channel}: {detail or f'exit code {result.returncode}'}")

        xml = decode_output(result.stdout)
        events = ET.fromstring(xml).findall("{*}Event") if xml else []
        if not events:
            return [], None
        if not updated.is_file() or not updated.stat().st_size:
            raise RuntimeError("Windows returned events without a continuation bookmark.")
        return events, updated.read_bytes()
