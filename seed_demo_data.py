"""Non-destructive sample USB and file transfer telemetry seeder for SOC-Lite demos."""

from datetime import datetime, timedelta
import getpass
import hashlib
import os
import socket
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import database


def _ts(minutes_ago):
    return (datetime.now() - timedelta(minutes=minutes_ago)).isoformat(timespec="seconds")


def main():
    database.init_db()
    username = getpass.getuser()
    hostname = socket.gethostname()

    sample_usb_events = [
        ("INSERT", "E:", "SanDisk Ultra USB 3.0", "SanDisk", "SDCZ48-032G-A1B2", "Removable Disk", "WMI-2003", "LOW", 45),
        ("REMOVE", "E:", "SanDisk Ultra USB 3.0", "SanDisk", "SDCZ48-032G-A1B2", "Removable Disk", "WMI-2004", "LOW", 40),
        ("INSERT", "F:", "Kingston DataTraveler 3.0", "Kingston", "KDT-992018-XY", "Removable Disk", "WMI-2003", "LOW", 30),
        ("INSERT", "G:", "Samsung Flash Drive FIT", "Samsung", "SAM-77412-FIT", "Removable Disk", "WMI-2003", "HIGH", 20),
        ("REMOVE", "F:", "Kingston DataTraveler 3.0", "Kingston", "KDT-992018-XY", "Removable Disk", "WMI-2004", "LOW", 15),
        ("INSERT", "E:", "Crucial X6 Portable SSD", "Micron", "CRX6-55012-PRO", "USB Attached SCSI", "WMI-2003", "LOW", 10),
        ("REMOVE", "G:", "Samsung Flash Drive FIT", "Samsung", "SAM-77412-FIT", "Removable Disk", "WMI-2004", "LOW", 5),
    ]

    for action, drive, name, mfr, serial, dtype, eid, sev, mins in sample_usb_events:
        ts = _ts(mins)
        raw = f"SeededDemo=True EventID={eid} Action={action} Drive={drive} Model={name} Serial={serial}"
        database.insert_usb_event(
            action=action,
            drive_letter=drive,
            device_name=name,
            manufacturer=mfr,
            serial_number=serial,
            device_type=dtype,
            username=username,
            hostname=hostname,
            event_id=eid,
            severity=sev,
            raw_data=raw,
            timestamp=ts,
        )
        alert_type = "USB_INSERTED" if action == "INSERT" else "USB_REMOVED"
        database.insert_alert(
            event_type=alert_type,
            severity=sev,
            description=f"[Demo] USB device {action.lower()} on {drive} ({name})",
            raw_data=raw,
            mitre_technique="T1052.001",
            timestamp=ts,
        )

    sample_transfers = [
        ("passwords_backup.txt", ".txt", 4096, "COPY", "F:", "Kingston DataTraveler 3.0", "HIGH", "SENSITIVE_KEYWORD", 28),
        ("payload_helper.ps1", ".ps1", 18432, "COPY", "F:", "Kingston DataTraveler 3.0", "HIGH", "EXECUTABLE_TO_USB", 27),
        ("quarterly_financials.xlsx", ".xlsx", 245760, "COPY", "F:", "Kingston DataTraveler 3.0", "MEDIUM", "SENSITIVE_DOC_TO_USB", 25),
        ("db_archive.zip", ".zip", 1048576, "COPY", "G:", "Samsung Flash Drive FIT", "MEDIUM", "ARCHIVE_TO_USB", 19),
        ("employee_salary_2026.csv", ".csv", 98304, "COPY", "G:", "Samsung Flash Drive FIT", "HIGH", "SENSITIVE_KEYWORD", 18),
        ("updater.exe", ".exe", 524288, "COPY", "G:", "Samsung Flash Drive FIT", "HIGH", "EXECUTABLE_TO_USB", 17),
        ("project_notes.docx", ".docx", 65536, "MODIFY", "E:", "Crucial X6 Portable SSD", "MEDIUM", "SENSITIVE_DOC_TO_USB", 9),
        ("diagram.png", ".png", 131072, "COPY", "E:", "Crucial X6 Portable SSD", "LOW", "FILE_COPY_TO_USB", 8),
        ("secret_keys.pem", ".pem", 2048, "COPY", "E:", "Crucial X6 Portable SSD", "HIGH", "SENSITIVE_KEYWORD", 7),
        ("export_bundle.7z", ".7z", 2097152, "COPY", "E:", "Crucial X6 Portable SSD", "MEDIUM", "ARCHIVE_TO_USB", 6),
    ]

    for fname, ext, size, op, drive, dev, sev, rule, mins in sample_transfers:
        ts = _ts(mins)
        sha = hashlib.sha256(f"{fname}:{size}:{ts}".encode("utf-8")).hexdigest()
        dest = f"{drive}\\{fname}"
        raw = f"SeededDemo=True op={op} dest={dest} size={size} sha256={sha} rule={rule}"
        database.insert_file_transfer(
            username=username,
            source_path=f"C:\\Users\\{username}\\Documents\\{fname}",
            destination_path=dest,
            file_name=fname,
            file_extension=ext,
            file_size_bytes=size,
            operation=op,
            usb_device=dev,
            drive_letter=drive,
            sha256_hash=sha,
            severity=sev,
            detection_rule=rule,
            raw_data=raw,
            timestamp=ts,
        )
        if sev in ("HIGH", "MEDIUM"):
            database.insert_alert(
                event_type=rule,
                severity=sev,
                description=f"[Demo] USB file transfer ({rule}): {fname} ({op}) on {drive} [{dev}]",
                raw_data=raw,
                mitre_technique="T1052.001",
                timestamp=ts,
            )

    print(f"Seeded {len(sample_usb_events)} USB events and {len(sample_transfers)} file transfer events.")


if __name__ == "__main__":
    main()
