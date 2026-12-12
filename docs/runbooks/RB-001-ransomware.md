# Runbook: Ransomware Detection & Response

## Metadata
- **ID**: RB-001
- **MITRE ATT&CK**: T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery)
- **Severity**: Critical
- **SLA**: MTTD < 5min | MTTA < 15min | MTTR < 2h
- **Owner**: SOC L3 + IR Lead
- **Last Reviewed**: 2026-12-05
- **Version**: 1.0

## Trigger
- **Alert Source**: Wazuh (Rule 100200+), Suricata (ransomware ruleset), Sigma (file_creation_suspicious_extensions), EDR
- **Rule IDs**: 
  - Wazuh: 100200, 100201, 100202 (file integrity + ransomware extensions)
  - Sigma: `file_creation_suspicious_extensions`, `process_creation_ransomware`
  - Suricata: `ET MALWARE Ransomware`
- **Log Source**: Windows Security (4663, 4656), Sysmon (11, 15), Linux auditd, EDR telemetry
- **False Positive Rate**: < 2% (backup software, legitimate encryption tools)

## Investigation Steps
1. **Enrichment** (Automated via Shuffle - < 2 min)
   - File hash lookup (VirusTotal, Hybrid Analysis, MalwareBazaar)
   - Process command line analysis (Sysmon EID 1)
   - Network connections from suspect process (Sysmon EID 3, Zeek)
   - User/account context (AD, MFA status, privileged groups)
   - Asset criticality (CMDB tier)

2. **Timeline Analysis** (Target: < 10 min)
   ```
   Sysmon Query:
   - EventID 1 (Process Create): ParentImage, CommandLine, Hashes
   - EventID 11 (File Create): TargetFilename, Extension (.encrypted, .locked, .ransom, random)
   - EventID 15 (File Stream): Alternate data streams
   - EventID 255 (Error): Access denied on volume shadow copy
   ```

3. **Scope Determination**
   - Count affected endpoints (Wazuh agent status + EDR)
   - Identify encryption scope (local only vs network shares)
   - Check for lateral movement (SMB, RDP, WMI, PsExec - Sysmon 1, 3, 8, 10)
   - Verify backup integrity (VSS status, backup job logs)

## Containment Actions
| Action | Automated | Manual | Rollback | ETA |
|--------|-----------|--------|----------|-----|
| Isolate host (EDR network quarantine) | ✅ Shuffle | | ✅ | < 2 min |
| Block C2 IPs at perimeter firewall | ✅ Shuffle | | ✅ | < 1 min |
| Disable compromised AD account | | ✅ L2 | ✅ | < 5 min |
| Revoke Kerberos tickets (krbtgt reset) | | ✅ L3 | N/A | < 30 min |
| Snapshot affected VMs | | ✅ L3 | N/A | < 10 min |
| Disable SMBv1 / restrict SMB signing | | ✅ L3 | ✅ | < 15 min |

**Decision Gate**: If > 5 hosts affected → Escalate to IR Lead immediately, activate war room.

## Eradication
- [ ] Identify initial access vector (phishing, exploit, valid accounts, supply chain)
- [ ] Remove malware artifacts (EDR quarantine + manual verification)
- [ ] Clean persistence:
  - Scheduled Tasks (Sysmon EID 129/130)
  - Services (sc query / Get-Service)
  - Run Keys (HKLM/HKCU\Software\Microsoft\Windows\CurrentVersion\Run*)
  - WMI Event Subscriptions (Get-WmiObject -Namespace root\subscription)
  - Startup Folder
  - COM Hijacking
  - DLL Search Order Hijacking
- [ ] Rotate ALL credentials for affected accounts + service accounts in same OU
- [ ] Patch exploited vulnerability (if applicable)
- [ ] Verify no remaining encrypted files on network shares

## Recovery
- [ ] Identify last clean backup (verify VSS not deleted - vssadmin list shadows)
- [ ] Restore from immutable backup (borgmatic/restic with immutability policy)
- [ ] Validate file integrity (hash comparison pre/post)
- [ ] Re-enable monitoring: Verify Sigma/Wazuh/Suricata rules firing on test events
- [ ] Canary deployment: Restore 1 non-critical host first, monitor 2h
- [ ] Gradual reintroduction by criticality tier
- [ ] 48h enhanced monitoring: Alert on ANY file create with suspicious extensions

## Post-Incident (Within 5 Business Days)
- [ ] Root Cause Analysis (5 Whys + Timeline reconstruction)
- [ ] Detection Gap Analysis:
  - Did Sigma rule fire? Latency?
  - Did Wazuh FIM catch it? 
  - Did Suricata see C2?
  - Was EDR telemetry complete?
- [ ] Runbook Updates: Update RB-001 based on findings
- [ ] Stakeholder Briefing: Executive summary + technical appendix
- [ ] Metrics Update: Record actual MTTD/MTTA/MTTR vs SLA

## References
- MITRE: https://attack.mitre.org/techniques/T1486/ | https://attack.mitre.org/techniques/T1490/
- Sigma Rules: 
  - `detections/sigma/host/file_creation_suspicious_extensions.yml`
  - `detections/sigma/host/process_creation_ransomware_behavior.yml`
- Wazuh Rules: `detections/wazuh/rules/0480-ransomware_extensions.xml`
- Suricata Rules: `detections/suricata/rules/ransomware.rules`
- Playbooks:
  - Shuffle: `playbooks/shuffle/rb-001-ransomware.json`
  - TheHive: `playbooks/thehive/rb-001-ransomware.json`
- Tools: `tools/ioc-enricher/main.py --hash <sha256> --ip <c2_ip> --domain <c2_domain>`

## Automation Scripts
```bash
# Quick triage
tools/detection-validator/validate.py --rule detections/sigma/host/file_creation_suspicious_extensions.yml --test-event tests/fixtures/ransomware_file_create.json

# IOC enrichment
tools/ioc-enricher/main.py --file hashes.txt --output enrichment.json

# Generate test events for validation
tools/log-generator/generate.py --scenario ransomware --count 100 --output tests/fixtures/
```