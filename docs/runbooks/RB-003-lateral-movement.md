# Runbook: Lateral Movement Detection & Response

## Metadata
- **ID**: RB-003
- **MITRE ATT&CK**: T1021 (Remote Services), T1550 (Use Alternate Authentication Material), T1210 (Exploitation of Remote Services)
- **Severity**: High
- **SLA**: MTTD < 15min | MTTA < 30min | MTTR < 4h
- **Owner**: SOC L2/L3
- **Last Reviewed**: 2026-12-05
- **Version**: 1.0

## Trigger
- **Alert Source**: Wazuh, Suricata, Sigma, Zeek, Defender for Identity
- **Rule IDs**:
  - **SMB/PSExec**: Sigma `process_creation_psexec`, `network_connection_smb_admin_shares`, Wazuh 100300+
  - **RDP**: Sigma `logon_type_10_remote_interactive`, `rdp_multiple_failed_logons`, Suricata `ET SCAN RDP`
  - **WMI**: Sigma `process_creation_wmi_lateral`, `wmi_event_subscription_persistence`
  - **WinRM**: Sigma `process_creation_winrm`, `winrm_service_start`
  - **SSH**: Sigma `linux_ssh_bruteforce`, `linux_ssh_key_theft`, Suricata `ET SCAN SSH`
  - **Pass-the-Hash/Ticket**: Sigma `pass_the_hash_overpass_the_hash`, `kerberos_tgs_request_anomaly`
- **Log Source**: Windows Security (4624, 4625, 4648, 4672, 5140, 5145), Sysmon (1, 3, 8, 10, 12, 13), Linux authlog, Zeek (smb, rdp, ssh), Suricata (network)
- **False Positive Rate**: 10-15% (admin activity, vulnerability scanners, backup software)

## Investigation Steps
1. **Enrichment** (Automated - < 3 min)
   - Source/Dest asset context (CMDB, tier, owner)
   - Account context: Admin? Service? Privileged groups? MFA?
   - Authentication type: NTLM vs Kerberos vs SSH key vs Password
   - Process context (if process creation): Parent, CommandLine, Hashes
   - Network context: Internal vs DMZ vs Cloud, port, protocol

2. **Timeline Analysis** (Target: < 20 min)
   ```
   Windows:
   - 4624 Logon Type 3 (Network), 10 (RDP), 9 (NewCredentials)
   - 4625 Failure: Status codes 0xC000006A (bad pwd), 0xC0000064 (user not found), 0xC0000072 (account disabled)
   - 4648 Explicit Credential Logon (RunAs, Scheduled Tasks)
   - 5140/5145 SMB Share Access (admin$, c$, ipc$)
   - Sysmon 1: psexec.exe, wmic.exe, winrs.exe, invoke-command, enter-pssession
   - Sysmon 3: SMB (445), RDP (3389), WinRM (5985/5986), WMI (135, dynamic)
   
   Linux:
   - authlog: Accepted password/publickey, Failed password
   - sshd: subsystem sftp, exec commands
   - auditd: EXECVE of ssh, scp, rsync, ansible
   ```

3. **Scope Determination**
   - Single hop vs multi-hop (compromised host → jump host → target)
   - Account reuse across systems (credential stuffing vs lateral)
   - Tooling: Native (PsExec, WMI, WinRM, RDP, SSH) vs Frameworks (CrackMapExec, Impacket, Evil-WinRM, Metasploit)
   - Persistence on target? (scheduled tasks, services, SSH keys, WMI subscriptions)

## Containment Actions
| Action | Automated | Manual | Rollback | ETA |
|--------|-----------|--------|----------|-----|
| Isolate source host (EDR) | ✅ Shuffle | | ✅ | < 2 min |
| Block source IP at segment firewall | ✅ Shuffle | | ✅ | < 1 min |
| Disable compromised account | | ✅ L2 | ✅ | < 5 min |
| Revoke sessions / tickets | ✅ Shuffle | | N/A | < 5 min |
| Disable SMBv1 / enforce signing | | ✅ L3 | ✅ | < 15 min |
| Restrict RDP/WinRM/SSH to admin subnet | | ✅ L3 | ✅ | < 30 min |
| Reset local admin passwords (LAPS) | ✅ Shuffle | | N/A | < 10 min |

## Eradication
- [ ] Remove artifacts on target: Scheduled tasks, services, WMI subscriptions, SSH authorized_keys, startup items
- [ ] Clean source host (if compromised): Same as RB-001/RB-002
- [ ] Rotate credentials used for lateral movement
- [ ] Patch exploited vulnerabilities (EternalBlue, BlueKeep, PrintNightmare, Zerologon, etc.)
- [ ] Verify no hidden admin accounts created (net user / Get-LocalUser)

## Recovery
- [ ] Validate network segmentation: SMB/RDP/WinRM/SSH restricted to admin VLAN
- [ ] Verify detection coverage: All lateral movement techniques have Sigma/Suricata rules
- [ ] Re-enable accounts with new credentials + MFA enforcement
- [ ] 72h enhanced monitoring: Alert on ANY admin share access, remote service creation, anomalous logon types

## Post-Incident (Within 5 Business Days)
- [ ] Attack Path Analysis: How did they move? What privileges? What could they reach?
- [ ] Segmentation Gap: Could they reach Tier 0 (DCs, PKI, PAM)? Tier 1 (servers)? Tier 2 (workstations)?
- [ ] Detection Gap: Which technique had NO rule? Which rule had high FP?
- [ ] Architecture: Tiered Admin model deployed? PAWs? LAPS? Credential Guard?
- [ ] Runbook Update: RB-003 improvements
- [ ] Metrics: Actual vs SLA

## References
- MITRE: T1021.002 (SMB), T1021.003 (RDP), T1021.004 (WinRM), T1021.006 (WMI), T1550.002 (PtH), T1550.003 (PtT)
- Sigma: `detections/sigma/host/process_creation_psexec.yml`, `detections/sigma/network/network_connection_smb_admin_shares.yml`
- Suricata: `detections/suricata/rules/lateral-movement.rules`
- Wazuh: `detections/wazuh/rules/0490-lateral_movement.xml`
- Playbooks: `playbooks/shuffle/rb-003-lateral-movement.json`

## Automation
```bash
# Hunt for lateral movement patterns
tools/detection-validator/hunt.py --rule detections/sigma/network/network_connection_smb_admin_shares.yml --timerange 30d

# Validate all lateral movement rules
tools/detection-validator/validate.py --rules-dir detections/sigma/host/ --tag lateral-movement
tools/detection-validator/validate.py --rules-dir detections/sigma/network/ --tag lateral-movement
```