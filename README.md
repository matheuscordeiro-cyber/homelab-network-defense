🛡️ homelab-network-defense
 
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
- [Como reproduzir](#-como-reproduzir)
- [Mapeamento MITRE ATT&CK](#-mapeamento-mitre-attck)
- [Aviso ético](#-aviso-ético)
---
 
## 🎯 Objetivo
 
Construir um ambiente que reproduza o fluxo de trabalho de um SOC: **coletar → detectar → investigar → responder → documentar**. Cada ataque simulado gera telemetria, uma regra de detecção e um relatório de incidente.
 
---
 
## 🏗️ Arquitetura do laboratório
 
 
```
VMware                   INTERNET / WAN
                               |
                         ┌─────▼─────┐
                         │  pfSense  │
                         │ Firewall  │      
                         └─────┬─────┘          ┌------Wireshark/Tshark 
                               |                |
                               |                |
                              LAN               |
                               |                |
                               |                |              
       ┌───────────────────────┼─────────────────────────┐
       │                       │                         │
   VLAN 10                  VLAN 20                   VLAN 30
   Atacante                   Alvo              Servidor linux/windows 
       |                       |                         |
       |                       |                         |  
  KALI LINUX           Maquina vulnerável               SIEM 
```
 
| VLAN | Função | Exemplo de faixa | Conteúdo |
|---|---|---|---|
| 10 | Atacante | 10.10.10.0/24 | Acesso administrativo |
| 20 | Alvo | 10.10.20.0/24 | Servidor web, WAF |
| 30 | Servidor | 10.10.30.0/24 | Domain Controller, estações Windows |
 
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
 
## ⚠️ Aviso ético
 
Todas as atividades ofensivas foram executadas **exclusivamente em ambiente próprio e isolado**, com finalidade educacional e defensiva.
 
---
 
## 👨‍💻 Autor
 
**Matheus Cordeiro** — [GitHub](https://github.com/matheuscordeiro-cyber)
 
