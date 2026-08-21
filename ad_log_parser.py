import xml.etree.ElementTree as ET
import sys

def parse_ad_privilege_changes(xml_file_path):
    ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
    flagged_events = []

    try:
        tree = ET.parse(xml_file_path)
        root = tree.getroot()

        for event in root.findall('.//ns:Event', ns):
            event_id_node = event.find('.//ns:System/ns:EventID', ns)
            if event_id_node is None:
                continue
                
            event_id = event_id_node.text

            if event_id == "4728":
                timestamp = event.find('.//ns:System/ns:TimeCreated', ns).attrib.get('SystemTime', 'Unknown Time')
                
                event_data = {}
                for data in event.findall('.//ns:EventData/ns:Data', ns):
                    name = data.attrib.get('Name')
                    if name:
                        event_data[name] = data.text

                target_user = event_data.get('MemberName', 'Unknown Target')
                target_group = event_data.get('TargetUserName', 'Unknown Group')
                actor_admin = event_data.get('SubjectUserName', 'Unknown Actor')

                alert = {
                    "Timestamp": timestamp,
                    "EventID": event_id,
                    "TargetUser": target_user.split(',')[0].replace('CN=', ''),
                    "AssignedGroup": target_group,
                    "ActionBy": actor_admin
                }
                flagged_events.append(alert)

        return flagged_events

    except FileNotFoundError:
        print(f"Error: The log file at '{xml_file_path}' does not exist.")
        return []
    except ET.ParseError:
        print("Error: Failed to parse XML.")
        return []

if __name__ == "__main__":
    sample_log = "security_events.xml" 
    alerts = parse_ad_privilege_changes(sample_log)
    if alerts:
        print(f"[!] Detected {len(alerts)} privilege modification events.")
