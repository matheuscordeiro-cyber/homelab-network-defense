# Log Generator

Synthetic log generator for testing detection rules across multiple log sources.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Generate Windows Security logs (Event ID 4624)
python generate.py --type windows-security --count 100 --output logs/windows_security.json

# Generate Sysmon logs (Event ID 1, 3, 7, 8, 10, 11, 12, 13, 15)
python generate.py --type sysmon --count 50 --output logs/sysmon.json

# Generate Linux auditd logs
python generate.py --type linux-audit --count 30 --output logs/auditd.json

# Generate Zeek logs
python generate.py --type zeek --count 20 --output logs/zeek.json

# Generate Suricata Eve logs
python generate.py --type suricata --count 25 --output logs/suricata.json

# Generate Wazuh agent logs
python generate.py --type wazuh --count 40 --output logs/wazuh.json

# Generate mixed logs with MITRE ATT&CK tags
python generate.py --type mixed --count 200 --mitre T1003,T1059,T1105 --output logs/mixed.json

# Use custom template
python generate.py --type windows-security --template templates/custom_4624.json --count 10
```

## Options

```
--type TYPE              Log type: windows-security, sysmon, linux-audit, zeek, suricata, wazuh, mixed
--count N                Number of events to generate
--output FILE            Output file (JSON lines format)
--template FILE          Custom Jinja2 template file
--mitre TTPs             Comma-separated MITRE ATT&CK technique IDs
--seed N                 Random seed for reproducibility
--format FORMAT          Output format: json, jsonl, csv
--verbose                Verbose output
```

## Templates

Templates are stored in `templates/` directory:

- `windows_security.json` - Event ID 4624 (LogonType 3/NTLM), 4625, 4672, 4688, 4768, 4769
- `sysmon.json` - Event IDs 1, 3, 5, 7, 8, 10, 11, 12, 13, 15
- `linux_audit.json` - auditd records (EXECVE, PATH, SYSCALL, etc.)
- `zeek.json` - conn.log, http.log, dns.log, ssl.log, notice.log
- `suricata.json` - Eve JSON (alert, http, dns, tls, flow)
- `wazuh.json` - Wazuh agent JSON format

## Custom Templates

Create a Jinja2 template with Faker variables:

```json
{
  "EventID": 4624,
  "TimeCreated": "{{ timestamp_iso }}",
  "Computer": "{{ hostname }}",
  "SubjectUserName": "{{ user_name }}",
  "IpAddress": "{{ ipv4_private }}",
  "LogonType": 3,
  "AuthenticationPackageName": "NTLM"
}
```

## MITRE ATT&CK Integration

When `--mitre` is specified, the generator injects technique-specific artifacts:

- T1003 (Credential Dumping): LSASS access patterns
- T1059 (Command & Scripting): PowerShell/CMD execution chains
- T1105 (Ingress Tool Transfer): File download patterns
- T1486 (Ransomware): File encryption patterns

## CI/CD Integration

```yaml
# Generate test events for Sigma rule validation
- name: Generate Test Events
  run: |
    python tools/log-generator/generate.py --type mixed --count 500 --mitre T1003,T1059,T1105,T1486 --output test_events.json
    python tools/detection-validator/validate.py --rules-dir detections/sigma/ --test-event test_events.json
```

## Architecture

- `LogTemplate`: Jinja2-based template engine
- `WindowsSecurityGenerator`: Event IDs 4624, 4625, 4672, 4688, 4768, 4769
- `SysmonGenerator`: Event IDs 1, 3, 5, 7, 8, 10, 11, 12, 13, 15
- `LinuxAuditGenerator`: auditd EXECVE, PATH, SYSCALL, CWD, SOCKADDR
- `ZeekGenerator`: conn, http, dns, ssl, notice, files, x509, ssh
- `SuricataGenerator`: Eve JSON alert, http, dns, tls, flow, ssh, smb
- `WazuhGenerator`: Wazuh agent JSON (syscheck, rootcheck, active-response)
- `MixedGenerator`: Combines all types with MITRE tagging