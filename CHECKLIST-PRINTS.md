# Checklist de Evidências — Projeto 1: SOC/Homelab

**Total: 5 prints** | Fonte da verdade: `Solution/TRACKER_PRINTS.csv` (IDs 1-5)

---

| ID | Descrição | Arquivo Esperado | Status |
|----|-----------|------------------|--------|
| 1 | Visão geral: topologia de rede com pfSense, VLANs e Wazuh | `homelab-network-defense/docs/img/1-01-topologia-pfsense.png` | ✅ concluido |
| 2 | Work principal: Wazuh Dashboard operacional (Security Events) | `homelab-network-defense/docs/img/1-02-wazuh-dashboard.png` | ✅ concluido |
| 3 | Work principal: pfSense interfaces e VLANs configuradas | `homelab-network-defense/docs/img/1-03-interfaces-vlans.png` | ✅ concluido |
| 4 | Work principal: Sysmon Event ID 1 (Process Create) no Wazuh | `homelab-network-defense/docs/img/1-04-sysmon-eid1.png` | ✅ concluido |
| 5 | Resultado/validação: Shuffle SOAR workflow executado com sucesso | `homelab-network-defense/docs/img/1-05-shuffle-soar.png` | ✅ concluido |

---

**Regras:**
- Marque apenas após captura real em VM própria
- Sanitize: retângulo preto sólido (não blur) para IPs, usuários, senhas
- Use apenas IPs RFC1918 (192.168.1.0/24)
- Evidências reais — não invente saídas