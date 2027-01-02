import argparse
import xml.etree.ElementTree as ET


EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
NAMESPACE = {"ns": EVENT_NAMESPACE}
# Member added to a security-enabled global, local or universal group.
DETECTION_EVENT_IDS = {"4728": "global", "4732": "local", "4756": "universal"}


def parse_ad_privilege_changes(xml_file_path):
    """Parse Windows Security Event XML and identify members added to security groups."""
    flagged_events = []

    try:
        tree = ET.parse(xml_file_path)
        root = tree.getroot()

        for event in root.findall(".//ns:Event", NAMESPACE):
            event_id_node = event.find(".//ns:System/ns:EventID", NAMESPACE)

            if event_id_node is None:
                continue

            event_id = event_id_node.text

            if event_id not in DETECTION_EVENT_IDS:
                continue

            time_created = event.find(".//ns:System/ns:TimeCreated", NAMESPACE)
            timestamp = (
                time_created.attrib.get("SystemTime", "Unknown Time")
                if time_created is not None
                else "Unknown Time"
            )

            event_data = {}

            for data in event.findall(".//ns:EventData/ns:Data", NAMESPACE):
                name = data.attrib.get("Name")

                if name:
                    event_data[name] = data.text or ""

            # Local group events often log MemberName as "-", so fall back to the SID.
            target_user = event_data.get("MemberName", "")
            if target_user in ("", "-"):
                target_user = event_data.get("MemberSid") or "Unknown Target"
            target_group = event_data.get("TargetUserName", "Unknown Group")
            actor_admin = event_data.get("SubjectUserName", "Unknown Actor")

            target_user = target_user.split(",", 1)[0].replace("CN=", "")

            flagged_events.append(
                {
                    "Timestamp": timestamp,
                    "EventID": event_id,
                    "TargetUser": target_user,
                    "AssignedGroup": target_group,
                    "ActionBy": actor_admin,
                }
            )

        return flagged_events

    except FileNotFoundError:
        print(f"Error: The log file at '{xml_file_path}' does not exist.")
        return []

    except ET.ParseError as error:
        print(f"Error: Failed to parse XML: {error}")
        return []


def print_alerts(alerts):
    """Display detected security events in a SOC-friendly format."""
    print("=" * 60)
    print("ACTIVE DIRECTORY SECURITY LOG ANALYSIS")
    print("=" * 60)
    print()

    if not alerts:
        print("[+] No group membership additions detected.")
        return

    print(
        f"[!] Detected {len(alerts)} group membership "
        "addition(s)."
    )
    print()

    for number, alert in enumerate(alerts, start=1):
        print(f"Event #{number}")
        print("-" * 60)
        print(f"Timestamp      : {alert['Timestamp']}")
        print(f"Event ID       : {alert['EventID']}")
        print(f"Target User    : {alert['TargetUser']}")
        print(f"Assigned Group : {alert['AssignedGroup']}")
        print(f"Action By      : {alert['ActionBy']}")
        print("-" * 60)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Parse Windows Security Event XML and detect "
            "members added to security groups (4728, 4732, 4756)."
        )
    )
    parser.add_argument(
        "xml_file",
        nargs="?",
        default="security_events.xml",
        help="Path to Windows Security Event XML file.",
    )

    args = parser.parse_args()
    alerts = parse_ad_privilege_changes(args.xml_file)
    print_alerts(alerts)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
