# homelab-network-defense — SOC Home Lab Reference Architecture

[![Blue Team](https://img.shields.io/badge/Blue%20Team-Defensive%20Security-0078D4?style=for-the-badge&logo=shield&logoColor=white)](https://github.com/matheuscordeiro-cyber/homelab-network-defense)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14.x-5A3E85?style=for-the-badge&logo=wazuh&logoColor=white)](https://wazuh.com)
[![Suricata](https://img.shields.io/badge/Suricata-7.x-EF3B2D?style=for-the-badge)](https://suricata.io)
[![Sysmon](https://img.shields.io/badge/Sysmon-14.x-0078D6?style=for-the-badge)](https://learn.microsoft.com/sysmon)
[![Shuffle](https://img.shields.io/badge/Shuffle-SOAR-6E40C9?style=for-the-badge)](https://shuffler.io)
[![TheHive](https://img.shields.io/badge/TheHive-5.x-FF6B35?style=for-the-badge)](https://thehive-project.org)
[![License](https://img.shields.io/badge/License-MIT-00C853?style=for-the-badge)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/matheuscordeiro-cyber/homelab-network-defense/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/matheuscordeiro-cyber/homelab-network-defense/actions)

> **Arquitetura de referência para laboratório SOC completo**: segmentação de rede, centralização de logs, detecção baseada em MITRE ATT&CK, automação de resposta (SOAR) e gestão de casos. Projetado para execução em VMware Workstation/Player com rede host-only isolada (192.168.1.0/24).

---

## 🎯 Objetivo

Entregar um **blueprint reproduzível** de SOC caseiro que demonstre competência em:

| Pilar | Entregável | Status |
|-------|------------|--------|
| **Rede & Segmentação** | pfSense (WAN/LAN/DMZ/SOC), VLANs, VPN WireGuard, DNSSEC, IPsec | ✅ Documentado |
| **SIEM/XDR** | Wazuh 4.14.x (manager + indexer + dashboard) + agents Linux/Windows | ✅ Configs prontas |
| **IDS/IPS** | Suricata 7.x inline + ruleset Emerging Threats + custom | ✅ Documentado |
| **Telemetria Host** | Sysmon 14.x (SwiftOnSecurity config) + auditd + Wazuh agents | ✅ Documentado |
| **Detecção** | Sigma 2.1 rules → Wazuh/Elastic/Splunk via CI/CD | ✅ Pipeline definido |
| **SOAR** | Shuffle workflows: enrichment, containment, notification | ✅ Documentado |
| **Case Mgmt** | TheHive 5.x + Cortex analyzers | ✅ Documentado |
| **Threat Intel** | MISP + feeds (AlienVault, Abuse.ch, MISP-project) | ✅ Documentado |
| **Métricas** | MTTD/MTTR dashboard, detection coverage (MITRE), false positive rate | ✅ Definido |

> ⚠️ **Laboratório isolado**: Todas as VMs rodam em rede `host-only` (192.168.1.0/24). pfSense 192.168.1.1 (gateway/DHCP), Ubuntu Server 192.168.1.13 (Wazuh/Sysmon/Shuffle), Kali Linux 192.168.1.4, Metasploitable 2 192.168.1.17. Nenhum serviço exposto à Internet. Snapshots obrigatórios antes de qualquer mudança.

## Evidências

Consulte `CHECKLIST-PRINTS.md` — **5 prints** no total:

| ID | Descrição | Arquivo |
|----|-----------|---------|
| 1 | Visão geral: topologia de rede com pfSense | 1-01-topologia-pfsense.png |
| 2 | Work principal: Wazuh Dashboard operacional (Security Events) | 1-02-wazuh-dashboard.png |
| 3 | Work principal: pfSense interfaces e VLANs configuradas | 1-03-interfaces-vlans.png |
| 4 | Work principal: Sysmon Event ID 1 (Process Create) no Wazuh | 1-04-sysmon-eid1.png |
| 5 | Resultado/validação: Shuffle SOAR workflow executado com sucesso | 1-05-shuffle-soar.png |

---

## 🏗️ Arquitetura (Visão Geral)

```mermaid
flowchart TB
    subgraph REDE_LAB[Rede Laboratório 192.168.1.0/24 — Host-Only]
        PFSENSE[pfSense\n192.168.1.1\nGateway + DHCP]
        UBUNTU[Ubuntu Server 24.04\n192.168.1.13\nWazuh + Sysmon + Shuffle]
        KALI[Kali Linux\n192.168.1.4\nAttacker VM]
        METASPLOITABLE[Metasploitable 2\n192.168.1.17\nTarget VM]
    end

    PFSENSE -->|DHCP / Routing| UBUNTU
    PFSENSE -->|DHCP / Routing| KALI
    PFSENSE -->|DHCP / Routing| METASPLOITABLE
    KALI -->|Attack Traffic| METASPLOITABLE
    UBUNTU -->|Sysmon/Wazuh/Shuffle| PFSENSE
    METASPLOITABLE -.->|Logs/Telemetria| UBUNTU
```

    subgraph PFSENSE[pfSense — Edge & Segmentation]
        WAN[WAN\n10.0.0.0/24]
        LAN[LAN\n192.168.10.0/24]
        DMZ[DMZ\n192.168.20.0/24]
        SOC_NET[SOC\n192.168.30.0/24]
        MGMT[MGMT\n192.168.40.0/24]
        VPN[WireGuard VPN\n192.168.50.0/24]
    end

    subgraph DMZ_ZONE[DMZ — Serviços Expostos]
        WEB[Web Server\nUbuntu + ModSecurity]
        MAIL[Mail Gateway\nPostfix + Rspamd]
        DNS[DNS Authoritativo\nUnbound + DNSSEC]
    end

    subgraph LAN_ZONE[LAN — Workstations]
        WIN10[Windows 10/11\nSysmon + Wazuh Agent]
        UBUNTU[Ubuntu 22.04/24.04\nauditd + Wazuh Agent]
    end

    subgraph SOC_ZONE[SOC — Infraestrutura de Segurança]
        WAZUH_M[Wazuh Manager\n4.14.x]
        WAZUH_I[Wazuh Indexer\nOpenSearch 2.x]
        WAZUH_D[Wazuh Dashboard\nKibana-based]
        SURICATA[Suricata 7.x\nIDS/IPS Inline]
        SHUFFLE[Shuffle SOAR\nWorkflows]
        THEHIVE[TheHive 5.x\nCase Management]
        CORTEX[Cortex\nAnalyzers/Responders]
        MISP[MISP\nThreat Intel]
        GRAYLOG[Graylog\nLog Collector\n(optional)]
    end

    subgraph MGMT_ZONE[Management]
        ANSIBLE[Ansible Control\nNode]
        VAULT[HashiCorp Vault\nSecrets]
        GITLAB[GitLab/GitHub\nCI/CD Sigma/YARA]
    end

    KALI -->|Attack Traffic| PFSENSE
    PFSENSE --> DMZ_ZONE
    PFSENSE --> LAN_ZONE
    PFSENSE --> SOC_ZONE
    PFSENSE --> MGMT_ZONE

    WIN10 -->|Sysmon/Wazuh| WAZUH_M
    UBUNTU -->|auditd/Wazuh| WAZUH_M
    WEB -->|ModSecurity/access| WAZUH_M
    MAIL -->|Rspamd/Postfix| WAZUH_M
    DNS -->|Unbound logs| WAZUH_M

    WAZUH_M --> WAZUH_I
    WAZUH_I --> WAZUH_D
    WAZUH_D -->|Alerts| SHUFFLE
    SHUFFLE -->|Enrichment| MISP
    SHUFFLE -->|Containment| PFSENSE
    SHUFFLE -->|Cases| THEHIVE
    THEHIVE --> CORTEX
    WAZUH_D -->|Suricata Eve| SURICATA
```

---

## 📁 Estrutura do Repositório (Atualizada)

```text
homelab-network-defense/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                 # CI: configs, sigma, docs, secrets
│   │   ├── sigma-validation.yml   # Sigma 2.1 compile + test
│   │   └── wazuh-rules-test.yml   # Wazuh rule syntax + logtest
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── configs/
│   ├── pfsense/                   # pfSense XML backups + scripts
│   │   ├── interfaces.md
│   │   ├── vlans.md
│   │   ├── rules.md
│   │   ├── wireguard.md
│   │   ├── dnssec.md
│   │   └── ipsec.md
│   ├── wazuh/                     # Wazuh 4.14.x configs
│   │   ├── manager/
│   │   │   ├── ossec.conf
│   │   │   ├── internal_options.conf
│   │   │   ├── rules/
│   │   │   │   ├── local_rules.xml
│   │   │   │   └── mitre_mapping.xml
│   │   │   └── decoders/
│   │   │       └── local_decoder.xml
│   │   ├── indexer/
│   │   │   └── opensearch.yml
│   │   ├── dashboard/
│   │   │   └── kibana.yml
│   │   ├── agents/
│   │   │   ├── linux/ossec.conf
│   │   │   └── windows/ossec.conf
│   │   └── active-response/
│   │       ├── firewall-drop.sh
│   │       └── disable-account.sh
│   ├── suricata/
│   │   ├── suricata.yaml
│   │   ├── threshold.config
│   │   ├── rules/
│   │   │   ├── emerging-threats/
│   │   │   └── custom/
│   │   └── eve.json (output config)
│   ├── sysmon/
│   │   ├── sysmon-config-14.xml   # SwiftOnSecurity v14
│   │   └── sysmon-install.ps1
│   ├── auditd/
│   │   ├── audit.rules.d/
│   │   └── auditd.conf
│   ├── wireguard/
│   │   ├── wg0.conf (template)
│   │   └── peer-template.conf
│   ├── modsecurity/
│   │   ├── modsecurity.conf
│   │   ├── crs-setup.conf
│   │   └── rules/
│   └── nginx/
│       └── nginx.conf (hardened)
├── detections/
│   ├── sigma/                     # Sigma 2.1 rules (MITRE ATT&CK v16 mapped)
│   │   ├── network/
│   │   ├── host/
│   │   ├── cloud/
│   │   └── correlation/           # Sigma correlation rules (spec 2.1)
│   ├── wazuh/
│   │   ├── custom-rules.xml
│   │   └── mitre-mapping.xml
│   └── suricata/
│       └── custom.rules
├── playbooks/
│   ├── shuffle/
│   │   ├── enrichment-ip.json
│   │   ├── enrichment-domain.json
│   │   ├── containment-host.json
│   │   ├── containment-network.json
│   │   └── notification-slack.json
│   └── thehive/
│       ├── case-template-ransomware.json
│       ├── case-template-phishing.json
│       └── observable-types.json
├── docs/
│   ├── 00-arquitetura-geral.md
│   ├── 01-segmentacao-rede.md
│   ├── 02-vlans.md
│   ├── 03-vpn-wireguard.md
│   ├── 04-ids-suricata.md
│   ├── 05-waf-modsecurity.md
│   ├── 06-dnssec.md
│   ├── 07-ipsec.md
│   ├── 08-siem-wazuh.md
│   ├── 09-telemetria-host.md
│   ├── 10-deteccao-sigma.md
│   ├── 11-soar-shuffle.md
│   ├── 12-case-mgmt-thehive.md
│   ├── 13-threat-intel-misp.md
│   ├── 14-metricas-mttd-mttr.md
│   ├── 15-purple-team.md
│   └── 16-hardening-siem.md
├── scripts/
│   ├── deploy/
│   │   ├── deploy-wazuh.sh
│   │   ├── deploy-suricata.sh
│   │   └── deploy-agents.sh
│   ├── validation/
│   │   ├── validate-sigma.py
│   │   ├── validate-wazuh-rules.py
│   │   └── test-suricata-rules.sh
│   └── maintenance/
│       ├── backup-wazuh.sh
│       ├── rotate-certificates.sh
│       └── update-threat-intel.sh
├── tools/                         # NOVO: Ferramentas de engenharia de detecção
│   ├── detection-validator/
│   │   ├── validate.py
│   │   ├── requirements.txt
│   │   └── README.md
│   ├── log-generator/
│   │   ├── generate.py
│   │   ├── templates/
│   │   │   ├── windows_security.json
│   │   │   ├── sysmon.json
│   │   │   ├── linux_audit.json
│   │   │   ├── zeek.json
│   │   │   ├── suricata.json
│   │   │   └── wazuh.json
│   │   ├── requirements.txt
│   │   └── README.md
│   └── ioc-enricher/
│       ├── main.py
│       ├── requirements.txt
│       └── README.md
├── docs/runbooks/                 # NOVO: Runbooks operacionais
│   ├── README.md                  # Template + índice
│   ├── RB-001-ransomware.md       # T1486, T1490
│   ├── RB-002-credential-theft.md # T1003, T1558, T1555
│   └── RB-003-lateral-movement.md # T1021, T1550, T1210
├── docs/attack-simulations/       # NOVO: Simulações de ataque
│   ├── atomic-red-team/
│   │   ├── README.md
│   │   ├── atomics/
│   │   ├── run-atomic.ps1
│   │   ├── run-atomic.sh
│   │   ├── invoke-atomictest.psm1
│   │   ├── config.yaml
│   │   └── validation/
│   │       ├── validate-detections.py
│   │       └── generate-report.py
│   └── caldera/
│       ├── README.md
│       ├── profiles/
│       │   ├── apt29.json
│       │   ├── apt41.json
│       │   ├── fin7.json
│       │   ├── ransomware-generic.json
│       │   └── insider-threat.json
│       ├── abilities/
│       ├── planners/
│       │   ├── batch.yml
│       │   ├── atomic.yml
│       │   └── adaptive.yml
│       ├── deploy-caldera.sh
│       ├── validate-campaign.py
│       └── compare-baseline.py
├── infrastructure/                # NOVO: IaC para lab
│   ├── terraform/
│   │   └── modules/
│   └── ansible/
│       ├── roles/
│       └── molecule/
│           └── default/
├── images/                        # Evidências (prints) — .gitkeep
├── CHECKLIST-PRINTS.md            # 20 prints obrigatórios
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                        # MIT
├── .gitignore
└── README.md
```

---

## 📚 Runbooks Operacionais (Novo)

O repositório agora inclui **runbooks padronizados** para resposta a incidentes, com SLAs definidos e integração com Shuffle SOAR:

| Runbook | ID | MITRE ATT&CK | SLA (MTTD/MTTA/MTTR) | Status |
|---------|----|--------------|----------------------|--------|
| Ransomware | RB-001 | T1486, T1490 | <5min / <15min / <2h | ✅ |
| Credential Theft | RB-002 | T1003, T1558, T1555 | <10min / <30min / <4h | ✅ |
| Lateral Movement | RB-003 | T1021, T1550, T1210 | <15min / <30min / <4h | ✅ |

**Estrutura dos runbooks** (`docs/runbooks/`):
- Metadata: ID, MITRE, Severity, SLA, Owner (SOC L2/L3), Version
- Trigger: Alert source, Rule ID, Log source, FP rate
- Investigation: Enrichment automático via Shuffle, Timeline Sysmon/Windows Security
- Containment: Ações de bloqueio, isolamento, coleta de evidências
- Eradication: Remediação, validação de limpeza
- Recovery: Restauração, monitoramento pós-incidente
- Lessons Learned: Atualização de regras, tuning de FP

---

## 🎯 Attack Simulations (Novo)

### Atomic Red Team (`docs/attack-simulations/atomic-red-team/`)
Validação automatizada de detecções via Atomic Red Team:

- **10 Técnicas cobertas**: T1003, T1021, T1059, T1071, T1083, T1105, T1110, T1486, T1547, T1566
- **Executores**: `run-atomic.ps1`, `run-atomic.sh`, `invoke-atomictest.psm1`
- **Configuração**: `config.yaml` com mapeamento técnica → regra Sigma/Wazuh
- **Validação**: `validation/validate-detections.py` + `generate-report.py`

### Caldera (`docs/attack-simulations/caldera/`)
Campanhas de adversary emulation:

- **5 Perfis**: APT29, APT41, FIN7, Ransomware Genérico, Insider Threat
- **Abilities** customizadas por técnica MITRE
- **Planners**: batch, atomic, adaptive
- **Deploy**: Docker Compose (`deploy-caldera.sh`)
- **Validação**: `validate-campaign.py`, `compare-baseline.py`

---

## 🛠️ Ferramentas de Engenharia de Detecção (Novo)

| Ferramenta | Descrição | Arquivo |
|------------|-----------|---------|
| **Detection Validator** | CLI para validar regras Sigma (offline/online), Wazuh, Suricata | `tools/detection-validator/validate.py` |
| **Log Generator** | Gerador de logs sintéticos (Windows Security, Sysmon, auditd, Zeek, Suricata, Wazuh) | `tools/log-generator/generate.py` |
| **IOC Enricher** | Enriquecimento multi-fonte (VT, AbuseIPDB, OTX, Hybrid Analysis, MalwareBazaar, URLhaus) com verdict/confidence | `tools/ioc-enricher/main.py` |

**Características comuns**:
- Funcionamento **offline/air-gapped** (sem dependência externa obrigatória)
- Rate limiting configurável
- Output estruturado (JSON/CSV)
- Integração com CI/CD

---

## 🛠️ Stack de Versões (Pinadas)

| Componente | Versão | Fonte | Notas |
|------------|--------|-------|-------|
| **Wazuh** | 4.14.11 | [wazuh.com](https://wazuh.com) | LTS 4.x; 5.0.0-rc3 disponível para testes |
| **OpenSearch** | 2.17.x | [opensearch.org](https://opensearch.org) | Backend do Wazuh Indexer |
| **Suricata** | 7.0.8 | [suricata.io](https://suricata.io) | IDS/IPS inline, Eve JSON output |
| **Sysmon** | 14.16 | [Microsoft](https://learn.microsoft.com/sysmon) | Config SwiftOnSecurity |
| **pfSense** | 2.7.2 / CE 2.7.x | [pfsense.org](https://pfsense.org) | Edge firewall + routing |
| **Shuffle** | Latest | [shuffler.io](https://shuffler.io) | SOAR (Docker) |
| **TheHive** | 5.2.x | [thehive-project.org](https://thehive-project.org) | Case management |
| **Cortex** | 3.1.x | [thehive-project.org](https://thehive-project.org) | Analyzers/Responders |
| **MISP** | 2.4.x | [misp-project.org](https://misp-project.org) | Threat Intel platform |
| **Sigma** | Spec 2.1.0 | [sigmahq.io](https://sigmahq.io) | Detection-as-Code |
| **YARA** | YARA-X 1.25.0 | [github.com/VirusTotal/yara-x](https://github.com/VirusTotal/yara-x) | Rust-based, 10x faster |
| **MITRE ATT&CK** | v16 | [attack.mitre.org](https://attack.mitre.org) | Mapeamento obrigatório |
| **NIST CSF** | 2.0 | [nist.gov](https://nist.gov/cyberframework) | Govern function included |
| **CIS Controls** | v8.1 | [cisecurity.org](https://cisecurity.org) | 18 controls, IG1/2/3 |
| **Python** | 3.11+ | [python.org](https://python.org) | 3.10 EOL out/2026 |
| **Ansible** | 2.16+ | [ansible.com](https://ansible.com) | Infrastructure as Code |

---

## 📋 Evidências Obrigatórias (Prints)

Consulte [`CHECKLIST-PRINTS.md`](CHECKLIST-PRINTS.md) — **20 prints** no total:

| Fase | Quantidade | Exemplos |
|------|------------|----------|
| Arquitetura & Rede | 4 | `images/1-1-arquitetura.png` → `images/1-4-vpn.png` |
| SIEM Wazuh | 5 | `images/2-1-wazuh-dashboard.png` → `images/2-5-agent-linux.png` |
| IDS/IPS Suricata | 2 | `images/3-1-suricata-eve.png`, `images/3-2-suricata-alert.png` |
| Telemetria Host | 3 | `images/4-1-sysmon-event.png`, `images/4-2-auditd-log.png`, `images/4-3-wazuh-fim.png` |
| Detecção Sigma | 2 | `images/5-1-sigma-ci.png`, `images/5-2-sigma-wazuh.png` |
| SOAR & Cases | 2 | `images/6-1-shuffle-workflow.png`, `images/6-2-thehive-case.png` |
| Purple Team | 2 | `images/7-1-atomic-red-team.png`, `images/7-2-detection-gap.png` |

> **Regra de ouro**: Mascare IPs públicos, hostnames, usuários, tokens. Use IPs RFC1918 (192.168.x.x, 10.x.x.x). Nunca commite credenciais reais.

---

## 🚀 Como Usar

```bash
git clone https://github.com/matheuscordeiro-cyber/homelab-network-defense.git
cd homelab-network-defense

# 1. Estude a arquitetura
cat docs/00-arquitetura-geral.md

# 2. Provisione pfSense (VMware host-only)
#    Importe configs/pfsense/*.xml ou aplique via GUI seguindo docs/01-segmentacao-rede.md

# 3. Deploy Wazuh stack (single-node ou cluster)
bash scripts/deploy/deploy-wazuh.sh

# 4. Instale agentes (Linux + Windows)
bash scripts/deploy/deploy-agents.sh

# 5. Deploy Suricata IDS/IPS
bash scripts/deploy/deploy-suricata.sh

# 6. Valide regras Sigma (spec 2.1)
python scripts/validation/validate-sigma.py detections/sigma/

# 7. Configure Shuffle SOAR + TheHive
#    Siga docs/11-soar-shuffle.md e docs/12-case-mgmt-thehive.md

# 8. Execute Purple Team (Atomic Red Team)
#    Siga docs/15-purple-team.md

# 9. Capture prints → images/ → marque CHECKLIST-PRINTS.md
```

---

## 🔬 Purple Team & Validation

| Atividade | Ferramenta | Frequência | Evidência |
|-----------|------------|------------|-----------|
| **Atomic Red Team** | `atomicredteam` | Semanal | `images/7-1-atomic-red-team.png` |
| **Detection Gap Analysis** | Custom script + MITRE | Mensal | `images/7-2-detection-gap.png` |
| **Sigma Rule Testing** | `sigma-cli` + `sigmac` (EOL) | Por PR | CI pipeline |
| **Wazuh Rule Logtest** | `wazuh-logtest` | Por PR | CI pipeline |
| **Suricata Rule Test** | `suricata -T` | Por PR | CI pipeline |
| **False Positive Tuning** | Manual + dashboard review | Contínua | TheHive cases |

---

## 🛡️ Referenciais Normativos

- **MITRE ATT&CK v16** — Mapeamento obrigatório em todas as regras (Sigma, Wazuh, Suricata)
- **NIST CSF 2.0** — 6 funções (Govern, Identify, Protect, Detect, Respond, Recover)
- **NIST SP 800-53 Rev. 5** — Controles de referência para SIEM/SOAR
- **ISO/IEC 27001:2022 Anexo A** — A.12 (Operações), A.16 (Gestão de incidentes)
- **CIS Controls v8.1** — IG1 (Básico), IG2 (Organizacional), IG3 (Avançado)
- **CIS Benchmarks** — Linux, Windows, Kubernetes, Cloud (hardening)
- **PCI-DSS v4.0.1** — Requisitos 10 (logs), 11 (testes), 12 (políticas)

---

## 📸 Evidências (Prints)

| # | Descrição | Arquivo |
|---|-----------|---------|
| 1 | Topologia de rede + pfSense Dashboard | ![Topologia pfSense](docs/img/homelab-network-defense-01-topologia-pfsense.png) |
| 2 | pfSense interfaces e VLANs configuradas | ![pfSense VLANs](docs/img/homelab-network-defense-02-pfsense-vlans.png) |
| 3 | Wazuh Dashboard operacional (Security Events) | ![Wazuh Dashboard](docs/img/homelab-network-defense-03-wazuh-dashboard.png) |
| 4 | Wazuh Agents Linux e Windows conectados | ![Wazuh Agents](docs/img/homelab-network-defense-04-wazuh-agents.png) |
| 5 | Sysmon Event ID 1 (Process Create) no Wazuh | ![Sysmon EID1](docs/img/homelab-network-defense-05-sysmon-eid1.png) |
| 6 | Shuffle SOAR workflow executado | ![Shuffle SOAR](docs/img/homelab-network-defense-06-shuffle-soar.png) |
| 7 | TheHive case criado com timeline | ![TheHive Case](docs/img/homelab-network-defense-07-thehive-case.png) |
| 8 | CHECKLIST-PRINTS.md preenchido (documento final) | ![Checklist Final](docs/img/homelab-network-defense-08-checklist-final.png) |

> **Importante**: Todos os prints devem estar **sanitizados** (IPs RFC1918, hostnames genéricos, sem credenciais reais). Use o script `../Solution/sanitize_print.sh` antes de commitar.

---

## ⚠️ Limitações e Ética

- **Lab isolado**: Rede host-only (RFC1918). Zero exposição Internet.
- **Snapshots obrigatórios**: Antes de qualquer deploy/alteração.
- **Dados sintéticos**: Logs de teste, IPs fictícios, usuários fake.
- **Não é produção**: Configs são referência; hardening adicional necessário para prod.
- **Autorização**: Testes de validação (Atomic Red Team) apenas em janela autorizada por escrito.
- **Sanitização**: Nunca commite IPs reais, hostnames, credenciais, tokens, chaves privadas.

---

## 🤝 Contribuindo

1. Fork → branch `feat/nova-regra-sigma` ou `docs/melhoria-wazuh`
2. Commits convencionais (`feat:`, `fix:`, `docs:`, `config:`)
3. CI deve passar:
   - Sigma 2.1 compile + unique IDs + MITRE tags
   - Wazuh rule syntax + logtest
   - Suricata config test (`suricata -T`)
   - Markdown lint + link check + secrets scan
4. PR com descrição: regra, MITRE technique, logsource, falso positivo esperado

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 📋 Evidências

Consulte [`CHECKLIST-PRINTS.md`](CHECKLIST-PRINTS.md) — **5 prints** no total:

| # | Descrição | Arquivo |
|---|-----------|---------|
| 1 | Visão geral: topologia de rede pfSense + Wazuh | ![1-01-topologia-pfsense](docs/img/1-01-topologia-pfsense.png) |
| 2 | Work principal: Wazuh Dashboard operacional (Security Events) | ![1-02-wazuh-dashboard](docs/img/1-02-wazuh-dashboard.png) |
| 3 | Work principal: pfSense interfaces e VLANs configuradas | ![1-03-interfaces-vlans](docs/img/1-03-interfaces-vlans.png) |
| 4 | Work principal: Sysmon Event ID 1 (Process Create) no Wazuh | ![1-04-sysmon-eid1](docs/img/1-04-sysmon-eid1.png) |
| 5 | Resultado/validação: Shuffle SOAR workflow executado com sucesso | ![1-05-shuffle-soar](docs/img/1-05-shuffle-soar.png) |

> **Importante**: A imagem só aparece quando o arquivo real for salvo (tamanho > 0).  
> Os nomes ficam no CSV e nos links acima. Para marcar como concluído, coloque o print  
> sanitizado (IPs RFC1918, sem credenciais reais) com tamanho maior que zero.  
> Use retângulo preto sólido para ocultar dados sensíveis — **não use blur**.

---

## 🔒 Segurança

- Reporte questões via [`SECURITY.md`](SECURITY.md)
- CI valida: secrets (truffleHog), Sigma IDs, Wazuh rule syntax, Suricata config, markdown links

---

## 📄 Licença

MIT — veja [`LICENSE`](LICENSE).

---

## 👤 Autor

**Matheus Cordeiro** — [GitHub](https://github.com/matheuscordeiro-cyber) | [LinkedIn](https://linkedin.com/in/matheuscordeiro-cyber)

> *"Detection is not a product you buy. It's a process you build."* — Ryan Stillions