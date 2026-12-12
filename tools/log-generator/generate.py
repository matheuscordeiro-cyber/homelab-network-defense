#!/usr/bin/env python3
"""
Log Generator for Detection Testing

Gera eventos de log sintéticos realistas para testar regras de detecção.
Suporta: Windows Security, Sysmon, Linux auditd, Zeek, Suricata, Wazuh.
"""

import argparse
import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Any
from dataclasses import dataclass, asdict
import ipaddress

# Templates de eventos baseados em logs reais
WINDOWS_SECURITY_TEMPLATES = {
    4624: {  # Logon Success
        "EventID": 4624,
        "EventType": "AuditSuccess",
        "LogonType": 3,
        "AccountName": "{user}",
        "AccountDomain": "{domain}",
        "LogonId": "{logon_id}",
        "IpAddress": "{src_ip}",
        "IpPort": "{src_port}",
        "WorkstationName": "{workstation}",
        "AuthenticationPackageName": "NTLM",
        "ProcessName": "C:\\Windows\\System32\\lsass.exe",
        "KeyLength": 0,
        "TransmittedServices": "-",
        "LmPackageName": "-",
        "RestrictedAdminMode": "-",
        "TargetOutboundDomainName": "-",
        "VirtualAccount": "%%1843",
        "TargetLinkedLogonId": "0x0",
        "ElevatedToken": "%%1842"
    },
    4625: {  # Logon Failure
        "EventID": 4625,
        "EventType": "AuditFailure",
        "LogonType": 3,
        "AccountName": "{user}",
        "AccountDomain": "{domain}",
        "Status": "0xC000006A",
        "SubStatus": "0x0",
        "LogonId": "0x0",
        "IpAddress": "{src_ip}",
        "IpPort": "{src_port}",
        "WorkstationName": "{workstation}",
        "ProcessName": "C:\\Windows\\System32\\lsass.exe",
        "AuthenticationPackageName": "NTLM"
    },
    4688: {  # Process Creation
        "EventID": 4688,
        "EventType": "AuditSuccess",
        "SubjectUserName": "{user}",
        "SubjectDomainName": "{domain}",
        "SubjectLogonId": "{logon_id}",
        "NewProcessId": "{pid}",
        "NewProcessName": "{process_path}",
        "TokenElevationType": "%%1936",
        "ProcessId": "{parent_pid}",
        "CommandLine": "{command_line}",
        "TargetUserName": "-",
        "TargetDomainName": "-",
        "TargetLogonId": "0x0",
        "ParentProcessName": "{parent_process}",
        "MandatoryLabel": "S-1-16-12288"
    },
    4672: {  # Special Logon (Admin)
        "EventID": 4672,
        "EventType": "AuditSuccess",
        "SubjectUserName": "{user}",
        "SubjectDomainName": "{domain}",
        "SubjectLogonId": "{logon_id}",
        "PrivilegeList": "SeAssignPrimaryTokenPrivilege\tSeAuditPrivilege\tSeBackupPrivilege\tSeChangeNotifyPrivilege\tSeCreateGlobalPrivilege\tSeCreatePagefilePrivilege\tSeCreatePermanentPrivilege\tSeCreateSymbolicLinkPrivilege\tSeCreateTokenPrivilege\tSeDebugPrivilege\tSeDelegateSessionUserImpersonatePrivilege\tSeImpersonatePrivilege\tSeIncreaseBasePriorityPrivilege\tSeIncreaseQuotaPrivilege\tSeIncreaseWorkingSetPrivilege\tSeLoadDriverPrivilege\tSeLockMemoryPrivilege\tSeMachineAccountPrivilege\tSeManageVolumePrivilege\tSeProfileSingleProcessPrivilege\tSeRelabelPrivilege\tSeRemoteShutdownPrivilege\tSeRestorePrivilege\tSeSecurityPrivilege\tSeShutdownPrivilege\tSeSyncAgentPrivilege\tSeSystemEnvironmentPrivilege\tSeSystemProfilePrivilege\tSeSystemtimePrivilege\tSeTakeOwnershipPrivilege\tSeTimeZonePrivilege\tSeTrustedCredManAccessPrivilege\tSeUndockPrivilege\tSeUnsolicitedInputPrivilege"
    },
    5140: {  # Network Share Access
        "EventID": 5140,
        "EventType": "AuditSuccess",
        "SubjectUserName": "{user}",
        "SubjectDomainName": "{domain}",
        "SubjectLogonId": "{logon_id}",
        "IpAddress": "{src_ip}",
        "IpPort": "{src_port}",
        "ShareName": "\\\\*\\{share}",
        "SharePath": "C:\\{share_path}",
        "RelativeTargetName": "{file_name}",
        "AccessMask": "0x100081",
        "AccessList": "SYNCHRONIZE\tReadData (or ListDirectory)\tReadAttributes\tReadExtendedAttributes"
    }
}

SYSMON_TEMPLATES = {
    1: {  # Process Create
        "EventID": 1,
        "EventType": "ProcessCreate",
        "UtcTime": "{utc_time}",
        "ProcessGuid": "{guid}",
        "ProcessId": "{pid}",
        "Image": "{process_path}",
        "FileVersion": "",
        "Description": "",
        "Product": "",
        "Company": "",
        "OriginalFileName": "",
        "CommandLine": "{command_line}",
        "CurrentDirectory": "{cwd}",
        "User": "{domain}\\{user}",
        "LogonGuid": "{logon_guid}",
        "LogonId": "{logon_id}",
        "TerminalSessionId": 1,
        "IntegrityLevel": "High",
        "Hashes": "SHA256={sha256},MD5={md5},IMP={imp},SHA1={sha1}",
        "ParentProcessGuid": "{parent_guid}",
        "ParentProcessId": "{parent_pid}",
        "ParentImage": "{parent_process}",
        "ParentCommandLine": "{parent_cmdline}",
        "ParentUser": "{parent_user}"
    },
    3: {  # Network Connection
        "EventID": 3,
        "EventType": "NetworkConnection",
        "UtcTime": "{utc_time}",
        "ProcessGuid": "{guid}",
        "ProcessId": "{pid}",
        "Image": "{process_path}",
        "User": "{domain}\\{user}",
        "Protocol": "tcp",
        "Initiated": "true",
        "SourceIp": "{src_ip}",
        "SourceHostname": "{src_host}",
        "SourcePort": "{src_port}",
        "SourcePortName": "",
        "DestinationIp": "{dst_ip}",
        "DestinationHostname": "{dst_host}",
        "DestinationPort": "{dst_port}",
        "DestinationPortName": "{port_name}"
    },
    8: {  # CreateRemoteThread
        "EventID": 8,
        "EventType": "CreateRemoteThread",
        "UtcTime": "{utc_time}",
        "ProcessGuid": "{guid}",
        "ProcessId": "{pid}",
        "Image": "{process_path}",
        "TargetProcessGuid": "{target_guid}",
        "TargetProcessId": "{target_pid}",
        "TargetImage": "{target_process}",
        "NewThreadId": "{thread_id}",
        "StartAddress": "0x{start_addr}",
        "StartModule": "{start_module}",
        "StartFunction": "{start_function}"
    },
    10: {  # Process Access
        "EventID": 10,
        "EventType": "ProcessAccess",
        "UtcTime": "{utc_time}",
        "SourceProcessGuid": "{src_guid}",
        "SourceProcessId": "{src_pid}",
        "SourceImage": "{src_process}",
        "TargetProcessGuid": "{tgt_guid}",
        "TargetProcessId": "{tgt_pid}",
        "TargetImage": "{tgt_process}",
        "GrantedAccess": "{granted_access}",
        "CallTrace": "UNKNOWN"
    },
    11: {  # File Create
        "EventID": 11,
        "EventType": "FileCreate",
        "UtcTime": "{utc_time}",
        "ProcessGuid": "{guid}",
        "ProcessId": "{pid}",
        "Image": "{process_path}",
        "TargetFilename": "{target_file}",
        "CreationUtcTime": "{utc_time}"
    }
}

LINUX_AUDIT_TEMPLATES = {
    "EXECVE": {
        "type": "EXECVE",
        "time": "{utc_time}",
        "uid": "{uid}",
        "gid": "{gid}",
        "pid": "{pid}",
        "ppid": "{ppid}",
        "exe": "{process_path}",
        "args": "{command_line}",
        "cwd": "{cwd}",
        "tty": "pts/{tty}",
        "comm": "{comm}",
        "key": "{key}"
    },
    "PATH": {
        "type": "PATH",
        "time": "{utc_time}",
        "item": 0,
        "name": "{file_path}",
        "inode": "{inode}",
        "dev": "08:01",
        "mode": "0100755",
        "ouid": 0,
        "ogid": 0,
        "rdev": "00:00",
        "obj": "system_u:object_r:bin_t:s0",
        "objtype": "NORMAL"
    },
    "USER_LOGIN": {
        "type": "USER_LOGIN",
        "time": "{utc_time}",
        "uid": "{uid}",
        "gid": "{gid}",
        "pid": "{pid}",
        "auid": "{auid}",
        "ses": "{ses}",
        "msg": "op=login acct=\"{user}\" exe=\"/usr/bin/sshd\" hostname=\"{src_ip}\" addr=\"{src_ip}\" terminal=ssh res=success",
        "key": "login"
    }
}

# Cenários de ataque
ATTACK_SCENARIOS = {
    "ransomware": {
        "description": "Ransomware encryption chain",
        "events": [
            {"template": "win_4688", "params": {"process_path": "C:\\Windows\\System32\\powershell.exe", "command_line": "powershell.exe -enc {base64_payload}", "parent_process": "C:\\Windows\\System32\\cmd.exe"}},
            {"template": "win_4688", "params": {"process_path": "C:\\Windows\\System32\\cmd.exe", "command_line": "cmd.exe /c vssadmin delete shadows /all /quiet", "parent_process": "C:\\Windows\\System32\\powershell.exe"}},
            {"template": "win_4688", "params": {"process_path": "C:\\Temp\\ransomware.exe", "command_line": "ransomware.exe --encrypt --ext .locked", "parent_process": "C:\\Windows\\System32\\powershell.exe"}},
            {"template": "sysmon_11", "params": {"process_path": "C:\\Temp\\ransomware.exe", "target_file": "C:\\Users\\{user}\\Documents\\file_{n}.locked"}},
            {"template": "sysmon_3", "params": {"process_path": "C:\\Temp\\ransomware.exe", "dst_ip": "192.168.100.50", "dst_port": 443, "port_name": "https"}},
        ]
    },
    "credential_dumping": {
        "description": "LSASS memory dump via multiple techniques",
        "events": [
            {"template": "win_4688", "params": {"process_path": "C:\\Windows\\System32\\rundll32.exe", "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump {pid} C:\\Temp\\lsass.dmp full", "parent_process": "C:\\Windows\\System32\\cmd.exe"}},
            {"template": "sysmon_8", "params": {"src_process": "C:\\Windows\\System32\\rundll32.exe", "tgt_process": "C:\\Windows\\System32\\lsass.exe"}},
            {"template": "sysmon_10", "params": {"src_process": "C:\\Windows\\System32\\rundll32.exe", "tgt_process": "C:\\Windows\\System32\\lsass.exe", "granted_access": "0x1010"}},
            {"template": "sysmon_11", "params": {"process_path": "C:\\Windows\\System32\\rundll32.exe", "target_file": "C:\\Temp\\lsass.dmp"}},
        ]
    },
    "lateral_movement_smb": {
        "description": "PsExec lateral movement via SMB",
        "events": [
            {"template": "win_4624", "params": {"user": "admin", "domain": "CORP", "src_ip": "192.168.10.20", "logon_type": 3}},
            {"template": "win_5140", "params": {"user": "admin", "domain": "CORP", "src_ip": "192.168.10.20", "share": "ADMIN$", "file_name": "PsExec.exe"}},
            {"template": "win_4688", "params": {"process_path": "C:\\Windows\\PsExec.exe", "command_line": "PsExec.exe \\\\192.168.10.30 -u admin -p {pass} cmd.exe", "parent_process": "C:\\Windows\\System32\\cmd.exe", "user": "admin", "domain": "CORP"}},
            {"template": "sysmon_3", "params": {"src_ip": "192.168.10.20", "dst_ip": "192.168.10.30", "dst_port": 445, "port_name": "microsoft-ds"}},
        ]
    },
    "kerberoasting": {
        "description": "Kerberoasting attack",
        "events": [
            {"template": "win_4688", "params": {"process_path": "C:\\Windows\\System32\\powershell.exe", "command_line": "powershell.exe -exec bypass -c \"Get-DomainUser -SPN | Get-DomainSPNTicket -Format Hashcat\"", "parent_process": "C:\\Windows\\System32\\cmd.exe"}},
            {"template": "win_4769", "params": {"user": "svc_sql", "domain": "CORP", "service_name": "MSSQLSvc", "ticket_options": "0x40810000"}},
        ]
    },
    "linux_ssh_bruteforce": {
        "description": "SSH brute force on Linux",
        "events": [
            {"template": "linux_user_login", "params": {"user": "root", "src_ip": "192.168.50.100", "result": "failed"}},
            {"template": "linux_user_login", "params": {"user": "admin", "src_ip": "192.168.50.100", "result": "failed"}},
            {"template": "linux_user_login", "params": {"user": "ubuntu", "src_ip": "192.168.50.100", "result": "failed"}},
            {"template": "linux_user_login", "params": {"user": "admin", "src_ip": "192.168.50.100", "result": "success"}},
            {"template": "linux_execve", "params": {"process_path": "/bin/bash", "command_line": "bash -c 'whoami; id; cat /etc/passwd'", "user": "admin"}},
        ]
    }
}

class LogGenerator:
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Dados para geração realista
        self.users = ["admin", "svc_sql", "svc_iis", "jdoe", "asmith", "bjohnson", "backup_svc", "monitoring"]
        self.domains = ["CORP", "LOCAL", "WORKGROUP"]
        self.workstations = ["WS-001", "WS-002", "SRV-DC01", "SRV-APP01", "SRV-DB01", "SRV-WEB01"]
        self.processes = [
            "C:\\Windows\\System32\\powershell.exe",
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Windows\\System32\\rundll32.exe",
            "C:\\Windows\\System32\\wmic.exe",
            "C:\\Windows\\System32\\mshta.exe",
            "C:\\Windows\\System32\\regsvr32.exe",
            "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
            "C:\\Windows\\System32\\svchost.exe"
        ]
        self.linux_processes = ["/bin/bash", "/bin/sh", "/usr/bin/python3", "/usr/bin/ssh", "/usr/bin/scp", "/usr/sbin/sshd"]
    
    def random_ip(self, private=True) -> str:
        if private:
            return f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
        return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    
    def random_port(self) -> int:
        return random.randint(1024, 65535)
    
    def random_guid(self) -> str:
        return str(uuid.uuid4()).upper()
    
    def random_hash(self, algo="sha256") -> str:
        length = 64 if algo == "sha256" else 32 if algo == "md5" else 40
        return "".join(random.choices("0123456789abcdef", k=length))
    
    def utc_now(self) -> str:
        return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    
    def fill_template(self, template: Dict, params: Dict) -> Dict:
        """Preenche template com parâmetros"""
        result = {}
        for key, value in template.items():
            if isinstance(value, str):
                # Substituir placeholders
                filled = value
                for pkey, pval in params.items():
                    filled = filled.replace(f"{{{pkey}}}", str(pval))
                # Placeholders padrão
                filled = filled.replace("{user}", params.get("user", random.choice(self.users)))
                filled = filled.replace("{domain}", params.get("domain", random.choice(self.domains)))
                filled = filled.replace("{src_ip}", params.get("src_ip", self.random_ip()))
                filled = filled.replace("{dst_ip}", params.get("dst_ip", self.random_ip()))
                filled = filled.replace("{src_port}", str(params.get("src_port", self.random_port())))
                filled = filled.replace("{dst_port}", str(params.get("dst_port", self.random_port())))
                filled = filled.replace("{workstation}", params.get("workstation", random.choice(self.workstations)))
                filled = filled.replace("{logon_id}", params.get("logon_id", f"0x{random.randint(0x100000, 0xFFFFFFF):X}"))
                filled = filled.replace("{pid}", str(params.get("pid", random.randint(1000, 65535))))
                filled = filled.replace("{parent_pid}", str(params.get("parent_pid", random.randint(1000, 65535))))
                filled = filled.replace("{process_path}", params.get("process_path", random.choice(self.processes)))
                filled = filled.replace("{parent_process}", params.get("parent_process", random.choice(self.processes)))
                filled = filled.replace("{command_line}", params.get("command_line", ""))
                filled = filled.replace("{parent_cmdline}", params.get("parent_cmdline", ""))
                filled = filled.replace("{cwd}", params.get("cwd", "C:\\Windows\\System32"))
                filled = filled.replace("{utc_time}", params.get("utc_time", self.utc_now()))
                filled = filled.replace("{guid}", params.get("guid", self.random_guid()))
                filled = filled.replace("{parent_guid}", params.get("parent_guid", self.random_guid()))
                filled = filled.replace("{sha256}", params.get("sha256", self.random_hash("sha256")))
                filled = filled.replace("{md5}", params.get("md5", self.random_hash("md5")))
                filled = filled.replace("{sha1}", params.get("sha1", self.random_hash("sha1")))
                filled = filled.replace("{imp}", params.get("imp", self.random_hash("md5")[:16]))
                filled = filled.replace("{logon_guid}", params.get("logon_guid", self.random_guid()))
                filled = filled.replace("{target_guid}", params.get("target_guid", self.random_guid()))
                filled = filled.replace("{target_pid}", str(params.get("target_pid", random.randint(1000, 65535))))
                filled = filled.replace("{target_process}", params.get("target_process", "C:\\Windows\\System32\\lsass.exe"))
                filled = filled.replace("{thread_id}", str(params.get("thread_id", random.randint(1000, 65535))))
                filled = filled.replace("{start_addr}", params.get("start_addr", "".join(random.choices("0123456789abcdef", k=12))))
                filled = filled.replace("{start_module}", params.get("start_module", "ntdll.dll"))
                filled = filled.replace("{start_function}", params.get("start_function", "Unknown"))
                filled = filled.replace("{granted_access}", params.get("granted_access", "0x1010"))
                filled = filled.replace("{target_file}", params.get("target_file", f"C:\\Temp\\file_{random.randint(1, 1000)}.txt"))
                filled = filled.replace("{share}", params.get("share", "ADMIN$"))
                filled = filled.replace("{share_path}", params.get("share_path", "Windows"))
                filled = filled.replace("{file_name}", params.get("file_name", "PsExec.exe"))
                filled = filled.replace("{src_host}", params.get("src_host", "WS-001"))
                filled = filled.replace("{dst_host}", params.get("dst_host", "SRV-APP01"))
                filled = filled.replace("{port_name}", params.get("port_name", ""))
                filled = filled.replace("{uid}", str(params.get("uid", random.randint(1000, 65535))))
                filled = filled.replace("{gid}", str(params.get("gid", random.randint(1000, 65535))))
                filled = filled.replace("{ppid}", str(params.get("ppid", random.randint(1, 65535))))
                filled = filled.replace("{comm}", params.get("comm", "bash"))
                filled = filled.replace("{key}", params.get("key", "audit"))
                filled = filled.replace("{tty}", str(params.get("tty", random.randint(0, 10))))
                filled = filled.replace("{inode}", str(params.get("inode", random.randint(100000, 999999))))
                filled = filled.replace("{auid}", str(params.get("auid", random.randint(1000, 65535))))
                filled = filled.replace("{ses}", str(params.get("ses", random.randint(1, 1000))))
                filled = filled.replace("{base64_payload}", params.get("base64_payload", "JABjAG0AZAAgAD0AIAAnAHcAaABvAGEAbQBpACcA"))
                filled = filled.replace("{n}", str(params.get("n", random.randint(1, 100))))
                filled = filled.replace("{pass}", params.get("pass", "P@ssw0rd123!"))
                filled = filled.replace("{service_name}", params.get("service_name", "MSSQLSvc"))
                filled = filled.replace("{ticket_options}", params.get("ticket_options", "0x40810000"))
                filled = filled.replace("{result}", params.get("result", "success"))
                result[key] = filled
            else:
                result[key] = value
        return result
    
    def generate_windows_security(self, event_id: int, params: Dict) -> Dict:
        template = WINDOWS_SECURITY_TEMPLATES.get(event_id, {})
        return self.fill_template(template, params or {})
    
    def generate_sysmon(self, event_id: int, params: Dict) -> Dict:
        template = SYSMON_TEMPLATES.get(event_id, {})
        return self.fill_template(template, params or {})
    
    def generate_linux_audit(self, event_type: str, params: Dict) -> Dict:
        template = LINUX_AUDIT_TEMPLATES.get(event_type, {})
        return self.fill_template(template, params or {})
    
    def generate_scenario(self, scenario_name: str, count: int = 1) -> List[Dict]:
        """Gera eventos para um cenário de ataque"""
        scenario = ATTACK_SCENARIOS.get(scenario_name)
        if not scenario:
            raise ValueError(f"Unknown scenario: {scenario_name}")
        
        events = []
        for _ in range(count):
            for step in scenario["events"]:
                template_key = step["template"]
                params = step["params"]
                
                if template_key.startswith("win_"):
                    event_id = int(template_key.split("_")[1])
                    events.append(self.generate_windows_security(event_id, params))
                elif template_key.startswith("sysmon_"):
                    event_id = int(template_key.split("_")[1])
                    events.append(self.generate_sysmon(event_id, params))
                elif template_key.startswith("linux_"):
                    event_type = template_key.split("_", 1)[1].upper()
                    events.append(self.generate_linux_audit(event_type, params))
        
        return events
    
    def generate_baseline(self, count: int = 100, event_types: List[str] = None) -> List[Dict]:
        """Gera baseline de atividade normal"""
        if event_types is None:
            event_types = ["win_4624", "win_4688", "sysmon_1", "sysmon_3", "linux_user_login", "linux_execve"]
        
        events = []
        for _ in range(count):
            et = random.choice(event_types)
            if et.startswith("win_"):
                event_id = int(et.split("_")[1])
                events.append(self.generate_windows_security(event_id, {}))
            elif et.startswith("sysmon_"):
                event_id = int(et.split("_")[1])
                events.append(self.generate_sysmon(event_id, {}))
            elif et.startswith("linux_"):
                event_type = et.split("_", 1)[1].upper()
                events.append(self.generate_linux_audit(event_type, {}))
        
        return events
    
    def save_events(self, events: List[Dict], filename: str, format: str = "json"):
        """Salva eventos em arquivo"""
        filepath = self.output_dir / filename
        if format == "json":
            with open(filepath, 'w') as f:
                for event in events:
                    f.write(json.dumps(event) + "\n")
        elif format == "json_array":
            with open(filepath, 'w') as f:
                json.dump(events, f, indent=2)
        print(f"Saved {len(events)} events to {filepath}")

def main():
    parser = argparse.ArgumentParser(description="Log Generator for Detection Testing")
    parser.add_argument("--scenario", choices=list(ATTACK_SCENARIOS.keys()), help="Attack scenario to generate")
    parser.add_argument("--baseline", action="store_true", help="Generate baseline normal activity")
    parser.add_argument("--count", type=int, default=1, help="Number of scenario repetitions")
    parser.add_argument("--output", type=str, default="generated_logs.json", help="Output filename")
    parser.add_argument("--format", choices=["json", "json_array"], default="json", help="Output format")
    parser.add_argument("--output-dir", type=Path, default=Path("tests/fixtures/logs"), help="Output directory")
    parser.add_argument("--list-scenarios", action="store_true", help="List available scenarios")
    
    args = parser.parse_args()
    
    if args.list_scenarios:
        print("Available scenarios:")
        for name, info in ATTACK_SCENARIOS.items():
            print(f"  {name}: {info['description']}")
        return
    
    generator = LogGenerator(args.output_dir)
    events = []
    
    if args.scenario:
        events = generator.generate_scenario(args.scenario, args.count)
    elif args.baseline:
        events = generator.generate_baseline(args.count)
    else:
        parser.error("Must specify --scenario or --baseline")
    
    generator.save_events(events, args.output, args.format)
    print(f"Generated {len(events)} events")

if __name__ == "__main__":
    main()