# 🛡️ homelab-network-defense
 
Laboratório de SOC (Detecção e Resposta) em ambiente isolado e segmentado, usado para simular ataques, coletar telemetria e validar a capacidade de detecção e resposta a incidentes.
 
![Blue Team](https://img.shields.io/badge/Blue%20Team-SOC-blue)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-005571)
![Suricata](https://img.shields.io/badge/IDS%2FIPS-Suricata-orange)
![pfSense](https://img.shields.io/badge/Firewall-pfSense-212121)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red)
 
---
 
## 📑 Índice
 
- [Objetivo](#-objetivo)
- [Arquitetura do laboratório](#-arquitetura-do-laboratório)
- [Ferramentas](#-ferramentas)
- [Módulos](#-módulos)
- [Estrutura do repositório](#-estrutura-do-repositório)
- [Como reproduzir](#-como-reproduzir)
- [Mapeamento MITRE ATT&CK](#-mapeamento-mitre-attck)
- [Status do projeto](#-status-do-projeto)
- [Aviso ético](#-aviso-ético)
---
 
## 🎯 Objetivo
 
Construir um ambiente que reproduza o fluxo de trabalho de um SOC: **coletar → detectar → investigar → responder → documentar**. Cada ataque simulado gera telemetria, uma regra de detecção e um relatório de incidente.
 
---
 
## 🏗️ Arquitetura do laboratório
 
> Exemplo de segmentação. Ajuste VLANs e faixas de IP para o seu ambiente e coloque o diagrama final em `docs/diagrams/`.
 
```
                    Internet / Host
                          │
                    ┌─────▼─────┐
                    │  pfSense  │  Firewall + ACLs (default deny)
                    └─────┬─────┘
      ┌──────────┬────────┼─────────┬──────────────┐
      │          │        │         │              │
  VLAN 10    VLAN 20   VLAN 30   VLAN 40        VLAN 50
  Gerência    DMZ      Corporativa Atacante     Ferramentas SOC
  (admin)   (web/WAF)  (AD + WS)   (Kali)    (Wazuh/TheHive/MISP)
```
 
| VLAN | Função | Exemplo de faixa | Conteúdo |
|---|---|---|---|
| 10 | Gerência | 10.10.10.0/24 | Acesso administrativo |
| 20 | DMZ | 10.10.20.0/24 | Servidor web, WAF |
| 30 | Corporativa | 10.10.30.0/24 | Domain Controller, estações Windows |
| 40 | Atacante | 10.10.40.0/24 | Kali Linux (simulação ofensiva) |
| 50 | SOC | 10.10.50.0/24 | Wazuh, TheHive, MISP, Velociraptor |
 
---
 
## 🧰 Ferramentas
 
| Camada | Ferramenta | Função |
|---|---|---|
| Infraestrutura | **VMware** | Virtualização, VLANs, DMZ e segmentação |
| Perímetro | **pfSense** | Firewall, ACLs e controle de tráfego |
| Rede | **Suricata** | IDS/IPS e detecção de ameaças |
| SIEM | **Wazuh** | Coleta de logs, correlação e monitoramento |
| SIEM (mercado) | **Splunk Free / Microsoft Sentinel** | Consultas (SPL/KQL), dashboards e alertas |
| Endpoint | **Sysmon** | Telemetria detalhada de endpoints Windows |
| EDR | **Wazuh Active Response / Defender for Endpoint (trial)** | Detecção e resposta em endpoints |
| Threat Intel / IR | **MISP + TheHive** | IOCs e gestão de incidentes |
| DFIR | **Velociraptor** | Coleta forense e threat hunting |
| Tráfego | **Wireshark / tcpdump** | Análise de pacotes |
| Detecção | **Sigma** | Regras de detecção versionadas |
| Validação | **Purple Team** | Ataque simulado + melhoria da defesa |
 
---
 
## 🧩 Módulos
 
### 🏢 1. Active Directory e Windows corporativo
- Domain Controller, estações ingressadas no domínio, usuários, grupos e GPOs.
- **Ataques simulados:** password spraying, Kerberoasting, pass-the-hash e enumeração com BloodHound.
- **Detecção:** eventos Windows (4624, 4625, 4768, 4769, 4672), Sysmon e regras Sigma/Wazuh/Splunk.
- **Entrega:** um relatório de incidente por ataque.
### 📧 2. Análise de phishing
- Análise de cabeçalhos (SPF, DKIM, DMARC), URLs e anexos em sandbox.
- Extração de IOCs, caso no TheHive e compartilhamento no MISP.
- Playbook: triagem, contenção, erradicação e comunicação ao usuário.
### 🔎 3. Threat hunting e DFIR
- Hunts com Velociraptor a partir de hipóteses baseadas em ATT&CK.
- Coleta forense de artefatos (processos, persistência, logs).
### 🗺️ 4. Cobertura MITRE ATT&CK
- Cada detecção mapeada para táticas e técnicas.
- Matriz no ATT&CK Navigator mostrando cobertura e lacunas.
---
 
## 📂 Estrutura do repositório
 
```
homelab-network-defense/
├── docs/
│   ├── diagrams/            # Diagramas de rede e fluxo de logs
│   └── architecture.md
├── configs/
│   ├── pfsense/             # Regras, VLANs, ACLs (sem credenciais)
│   ├── suricata/
│   ├── wazuh/
│   └── sysmon/
├── detections/
│   ├── sigma/
│   ├── wazuh-rules/
│   └── splunk/
├── ad-lab/                  # Construção do domínio e GPOs
├── attack-simulations/      # Cada ataque: passos, logs, detecção
├── phishing-analysis/
├── incident-reports/        # Relatórios no formato padrão
├── mitre/                   # Navigator layer (.json)
└── evidence/                # Prints e capturas (sem dados sensíveis)
```
 
---
 
## ⚙️ Como reproduzir
 
1. Instale o VMware e crie as redes virtuais (VLANs) conforme `docs/architecture.md`.
2. Implante o pfSense e aplique as regras de `configs/pfsense/`.
3. Suba o Wazuh e instale os agentes nas máquinas do laboratório.
4. Instale o Sysmon com a configuração de `configs/sysmon/`.
5. Carregue as regras de `detections/` e execute os testes em `attack-simulations/`.
> Requisitos mínimos sugeridos: 16 GB de RAM, 100 GB de disco e VMware Workstation.
 
---
 
## 🗺️ Mapeamento MITRE ATT&CK
 
| Ataque simulado | Técnica | Fonte de detecção | Regra |
|---|---|---|---|
| Password spraying | T1110.003 | Eventos 4625 | `detections/sigma/...` |
| Kerberoasting | T1558.003 | Evento 4769 | `detections/sigma/...` |
| Pass-the-hash | T1550.002 | Eventos 4624 / Sysmon | `detections/sigma/...` |
| Enumeração de domínio | T1087.002 | Sysmon / Suricata | `detections/sigma/...` |
 
*(preencha os caminhos conforme publicar as regras)*
 
---
 
## 📊 Status do projeto
 
- [ ] Segmentação de rede e firewall (pfSense)
- [ ] Suricata em modo IDS
- [ ] Wazuh com agentes e Sysmon
- [ ] Domínio AD e GPOs
- [ ] Ataques simulados com detecção (AD)
- [ ] Análise de phishing documentada
- [ ] TheHive + MISP integrados
- [ ] Velociraptor e hunts
- [ ] Splunk/Sentinel configurado
- [ ] Matriz ATT&CK Navigator
*Marque apenas o que já está concluído e documentado.*
 
---
 
## ⚠️ Aviso ético
 
Todas as atividades ofensivas foram executadas **exclusivamente em ambiente próprio e isolado**, com finalidade educacional e defensiva.
 
---
 
## 👨‍💻 Autor
 
**Matheus Cordeiro** — [GitHub](https://github.com/matheuscordeiro-cyber)
 
