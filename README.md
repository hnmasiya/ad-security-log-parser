# Active Directory Security Log Parser

**Windows / Active Directory Security · Python · SOC Detection**

A Python-based security analytics tool that parses Windows Security Event XML and detects members added to security groups (**Event IDs 4728, 4732 and 4756**).

### Recruiter Quick View

- **Security use case:** privileged/security-sensitive Active Directory group-change detection
- **Workflow:** Windows Security Logs → XML Parsing → Event Filtering → Alert Extraction → Analyst Output
- **Language:** Python 3
- **Detection signal:** Windows Event IDs 4728, 4732, 4756
- **SOC relevance:** initial alert generation and triage support
- **Evidence boundary:** sanitized test data; not a production monitoring system

> **Portfolio note:** This is a focused standalone companion project. The authoritative, recruiter-facing collection of this work is maintained in [hnmasiya/cybersecurity-portfolio](https://github.com/hnmasiya/cybersecurity-portfolio), under `Active-Directory/Detection-Lab/` and related SOC evidence.

## Security Use Case

Unauthorized changes to privileged or security-sensitive Active Directory groups can indicate:

- Privilege escalation
- Unauthorized account changes
- Persistence activity
- Compromised administrator accounts
- Insider threat activity

Event IDs **4728** (global), **4732** (local) and **4756** (universal) are therefore useful detection signals during Active Directory security monitoring.

## What This Tool Does

The analyzer:

1. Reads Windows Security Event XML.
2. Identifies Event IDs `4728`, `4732` and `4756`.
3. Extracts the event timestamp.
4. Identifies the account added to the group.
5. Identifies the target security group.
6. Identifies the account that performed the action.
7. Produces a SOC-friendly alert summary.
8. Supports multiple matching events in one XML file.
9. Handles missing files and malformed XML without crashing.

## Example Detection

Given an event containing:

```text
Event ID:       4728
Target User:    JDoe
Assigned Group: Domain Admins
Action By:      AdminUser
```

The analyzer produces a SOC-friendly alert identifying the timestamp, affected account, target group, and account responsible for the change.

## Technology

- **Python 3**
- `xml.etree.ElementTree`
- Windows Security Event XML
- Active Directory security monitoring
- Event IDs 4728, 4732, 4756
- Command-line analysis

## Detection Logic

The parser filters Windows Security Events for **Event IDs 4728, 4732 and 4756** and extracts the key fields required for initial investigation:

| Field | Purpose |
|---|---|
| Timestamp | When the change occurred |
| Event ID | Windows security event identifier |
| Target User | Account added to the group |
| Assigned Group | Security group affected |
| Action By | Account that performed the change |

This creates a simple detection pipeline that can serve as an initial investigation aid for SOC analysts.

## Running the Analyzer

Run against the included sample data:

```bash
python3 ad_log_parser.py
```

Or provide another Windows Security Event XML file:

```bash
python3 ad_log_parser.py path/to/security_events.xml
```

## Sample Data

The repository includes `security_events.xml`, with three sanitized group-addition events, and `benign_events.xml`, with events that should not raise an alert (a logon, 4624, and a member removal, 4729).

No production credentials, secrets, or personal data are required.

## Validation

Syntax-check the analyzer with:

```bash
python3 -m py_compile ad_log_parser.py
```

Example result:

```text
[!] Detected 3 group membership addition(s).
```

## Security Context

A group addition should not automatically be treated as malicious. Legitimate administrative activity can generate the same event.

In a real SOC environment, analysts would correlate the event with:

- Change-management records
- User identity and role
- Source host
- Authentication activity
- Other Windows Security Events
- Existing SIEM alerts
- Privileged access policies

The tool therefore demonstrates **detection and initial triage**, rather than making a definitive malicious/benign determination.

## Author

**Hazvinei Nomatter Masiya**

Cybersecurity · Security Operations · IT Security

[Main cybersecurity portfolio](https://github.com/hnmasiya/cybersecurity-portfolio) · [GitHub profile](https://github.com/hnmasiya)

## Lab write-up

**What I tested:** a Python tool that reads Windows Security Event XML and picks out members added to security groups (4728, 4732, 4756).

**What I found:** on the sanitised sample file it detected all 3 additions. On the benign file (a logon and a member removal) it raised no alert.

**What I'd fix next:** flag only privileged groups, so routine additions do not raise alerts.
