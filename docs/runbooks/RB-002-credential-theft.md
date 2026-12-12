# Runbook: Credential Theft / Dumping Detection

## Metadata
- **ID**: RB-002
- **MITRE ATT&CK**: T1003 (OS Credential Dumping), T1558 (Steal/Kerberoast), T1555 (Credentials from Password Stores)
- **Severity**: High
- **SLA**: MTTD < 10min | MTTA < 30min | MTTR < 4h
- **Owner**: SOC L2/L3
- **Last Reviewed**: 2026-12-05
- **Version**: 1.0

## Trigger
- **Alert Source**: Wazuh (Rule 100100+), Sysmon (EID 8, 10), Sigma, Defender for Identity
- **Rule IDs**:
  - Sysmon EID 8 (CreateRemoteThread): lsass.exe targeting
  - Sysmon EID 10 (Process Access): GrantedAccess 0x1010 (VM_READ | PROCESS_QUERY_LIMITED_INFORMATION)
  - Sigma: `process_access_lsass_dump`, `process_creation_lsass_dump_tools`, `kerberoasting_request`
  - Wazuh: 100100 (gsecdump), 100101 (mimikatz), 100102 (sekurlsa), 100103 (comsvcs.dll)
- **Log Source**: Sysmon, Windows Security (4688, 4672), Linux auditd (ptrace)
- **False Positive Rate**: ~5% (legitimate debuggers, AV/EDR scanning, memory forensics tools)

## Investigation Steps
1. **Enrichment** (Automated - < 3 min)
   - Process details: Image, CommandLine, ParentImage, Hashes (Sysmon EID 1)
   - Target process: lsass.exe, LSASS memory access patterns
   - Tool identification: mimikatz, sekurlsa, comsvcs.dll, procdump, rundll32, sqldumper, werfault
   - Network connections from suspect process (Sysmon EID 3)
   - User context: Admin? Service account? MFA enrolled?

2. **Timeline Analysis** (Target: < 15 min)
   ```
   Key Events:
   - EventID 1: Process creation of dump tool
   - EventID 8: CreateRemoteThread → lsass.exe
   - EventID 10: Process Access → lsass.exe with 0x1010
   - EventID 11: File creation (dmp file, .kirbi tickets)
   - EventID 12/13: Registry (HKLM\SYSTEM\CurrentControlSet\Control\Lsa)
   ```

3. **Scope Determination**
   - Single host vs multiple (lateral movement?)
   - Which accounts compromised? (kerberoast = service accounts; lsass = logged-on users)
   - Persistence established? (scheduled tasks, services, WMI)
   - Data staged for exfiltration?

## Containment Actions
| Action | Automated | Manual | Rollback | ETA |
|--------|-----------|--------|----------|-----|
| Isolate host (EDR) | ✅ Shuffle | | ✅ | < 2 min |
| Force password reset (affected accounts) | | ✅ L2 | N/A | < 10 min |
| Reset krbtgt (if Kerberoast/Golden Ticket suspected) | | ✅ L3 | N/A | < 30 min |
| Revoke all Kerberos tickets (klist purge) | ✅ Shuffle | | N/A | < 5 min |
| Disable compromised service accounts | | ✅ L2 | ✅ | < 10 min |
| Enable Protected Users group for admins | | ✅ L3 | ✅ | < 15 min |

## Eradication
- [ ] Remove dump tools/artifacts (mimikatz, .dmp files, .kirbi tickets)
- [ ] Clean persistence (same as RB-001)
- [ ] Rotate ALL potentially exposed credentials:
  - User passwords (logged on during dump)
  - Service account passwords (if kerberoasted)
  - Computer account passwords (if DCSync suspected)
  - krbtgt (2x reset, 10h apart)
- [ ] Verify no Silver/Golden Tickets in environment (Pac verification)
- [ ] Patch: Credential Guard enabled? LSASS RunAsPPL? (Windows 10 1809+/Server 2019+)

## Recovery
- [ ] Verify monitoring: LSASS access detection firing (Sysmon 8, 10 + Sigma)
- [ ] Validate Credential Guard / LSASS PPL status on all endpoints
- [ ] Re-enable accounts with new credentials
- [ ] 72h enhanced monitoring: Alert on ANY lsass access, Kerberos TGS-REQ anomalies

## Post-Incident (Within 5 Business Days)
- [ ] Root Cause: Initial access vector? Phishing? Valid accounts? Vulnerability?
- [ ] Detection Gap: Did we catch it at dump time or post-exploitation?
- [ ] Architecture Review: Credential Guard deployment %, LAPS deployment, Tiered Admin model
- [ ] Runbook Update: RB-002 improvements
- [ ] Metrics: Actual vs SLA

## References
- MITRE: T1003, T1003.001, T1558.003, T1555.003
- Sigma: `detections/sigma/host/process_access_lsass_dump.yml`, `detections/sigma/host/kerberoasting_request.yml`
- Wazuh: `detections/wazuh/rules/0470-credential_dumping.xml`
- Tools: `tools/ioc-enricher/main.py --process-name mimikatz --hash <sha256>`
- Playbooks: `playbooks/shuffle/rb-002-credential-theft.json`

## Automation
```bash
# Validate LSASS detection rules
tools/detection-validator/validate.py --rule detections/sigma/host/process_access_lsass_dump.yml --test-event tests/fixtures/lsass_access.json

# Hunt for historical credential dumping
tools/detection-validator/hunt.py --rule detections/sigma/host/process_access_lsass_dump.yml --timerange 7d --output hunt-results.json
```