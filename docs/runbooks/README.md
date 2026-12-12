# Runbooks — Incident Response Playbooks

Estrutura padronizada para runbooks operacionais. Cada runbook segue o template obrigatório.

## Template Obrigatório

```markdown
# Runbook: [Nome do Incidente]

## Metadata
- **ID**: RB-XXXX
- **MITRE ATT&CK**: TXXXX.X
- **Severity**: Critical/High/Medium/Low
- **SLA**: MTTD < 15min | MTTA < 30min | MTTR < 4h
- **Owner**: SOC L2/L3
- **Last Reviewed**: YYYY-MM-DD
- **Version**: X.Y

## Trigger
- **Alert Source**: Wazuh/Suricata/Sigma/Shuffle
- **Rule ID**: XXXXX
- **Log Source**: Windows Security / Linux Audit / Network Flow / Cloud Trail
- **False Positive Rate**: X%

## Investigation Steps
1. **Enrichment** (Automated via Shuffle)
   - IOC lookup (VirusTotal, AbuseIPDB, OTX)
   - Asset context (CMDB, owner, criticality)
   - User context (AD, HR system, MFA status)

2. **Timeline Analysis**
   - Process tree (Sysmon EID 1, 3, 5, 7, 8, 10, 11, 12, 13, 15)
   - Network connections (Zeek, Suricata, firewall logs)
   - Authentication events (4624, 4625, 4672, 4688, 4768, 4769)

3. **Scope Determination**
   - Lateral movement indicators
   - Persistence mechanisms
   - Data staging/exfiltration

## Containment Actions
| Action | Automated | Manual | Rollback |
|--------|-----------|--------|----------|
| Block IP at firewall | ✅ Shuffle | | ✅ |
| Isolate host (EDR) | ✅ Shuffle | | ✅ |
| Disable AD account | | ✅ L2 | ✅ |
| Revoke session tokens | ✅ Shuffle | | ✅ |
| Snapshot VM | | ✅ L3 | N/A |

## Eradication
- [ ] Malware removal (EDR/Defender)
- [ ] Persistence cleanup (scheduled tasks, services, Run keys, WMI)
- [ ] Credential rotation (affected accounts + service accounts)
- [ ] Patch vulnerability (if exploitation)

## Recovery
- [ ] Restore from clean backup (verify integrity)
- [ ] Validate monitoring coverage (detection rules firing)
- [ ] Gradual reintroduction (canary → full)
- [ ] Post-recovery monitoring (48h enhanced)

## Post-Incident
- [ ] Root cause analysis (5 Whys)
- [ ] Detection gap identification
- [ ] Runbook update
- [ ] Stakeholder briefing
- [ ] Metrics update (MTTD/MTTA/MTTR)

## References
- MITRE: https://attack.mitre.org/techniques/TXXXX/
- Sigma Rule: `detections/sigma/host/...`
- Wazuh Rule: `detections/wazuh/rules/...`
- Suricata Rule: `detections/suricata/rules/...`
- Playbook: `playbooks/shuffle/...` / `playbooks/thehive/...`

## Automation
- **Shuffle Playbook**: `playbooks/shuffle/rb-xxxx.json`
- **TheHive Template**: `playbooks/thehive/rb-xxxx.json`
- **Enrichment**: `tools/ioc-enricher/main.py --ioc <value>`