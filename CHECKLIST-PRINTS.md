# Checklist de Evidências — Projeto SOC/Wazuh/Sysmon/Shuffle

**Total: 25 prints** | Fonte da verdade: `Solution/TRACKER_PRINTS.csv` (IDs 1-25)

---

|| ID | Projeto | Descrição | Arquivo Esperado | Status |
|----|---------|-----------|------------------|--------|
| 1 | SOC/Homelab | Visão geral: topologia de rede com pfSense | `homelab-network-defense/docs/img/1-01-topologia-pfsense.png` | ✅ concluido |
| 2 | SOC/Homelab | Work principal: Wazuh Dashboard operacional (Security Events) | `homelab-network-defense/docs/img/1-02-wazuh-dashboard.png` | ✅ concluido |
| 3 | SOC/Homelab | Work principal: pfSense interfaces e VLANs configuradas | `homelab-network-defense/docs/img/1-03-interfaces-vlans.png` | ✅ concluido |
| 4 | SOC/Homelab | Work principal: Sysmon Event ID 1 (Process Create) no Wazuh | `homelab-network-defense/docs/img/1-04-sysmon-eid1.png` | ✅ concluido |
| 5 | SOC/Homelab | Resultado/validação: Shuffle SOAR workflow executado com sucesso | `homelab-network-defense/docs/img/1-05-shuffle-soar.png` | ✅ concluido |
| 6 | cybersec-automation-dev | Visão geral: Pipeline CI/CD GitHub Actions estrutura | `cybersec-automation-dev/docs/img/2-01-pipeline-ci.png` | ✅ concluido |
| 7 | cybersec-automation-dev | Work principal: Pipeline CI passing (all jobs green) | `cybersec-automation-dev/docs/img/2-02-pipeline-passing.png` | ✅ concluido |
| 8 | cybersec-automation-dev | Work principal: Sigma 2.1 compile + test passing | `cybersec-automation-dev/docs/img/2-03-sigma-test.png` | ✅ concluido |
| 9 | cybersec-automation-dev | Work principal: Wazuh rule logtest passing | `cybersec-automation-dev/docs/img/2-04-wazuh-rule-test.png` | ✅ concluido |
| 10 | cybersec-automation-dev | Resultado/validação: FIM hash baseline + verify | `cybersec-automation-dev/docs/img/2-05-fim-verify.png` | ✅ concluido |
| 11 | CTF/Remediação | Visão geral: Metasploitable 2 em rede 192.168.1.0/24 via pfSense DHCP | `CTF-LAB-Solutions/images/3-01-metasploitable2-rede.png` | ✅ concluido |
| 12 | CTF/Remediação | Work principal: Enumeração Nmap (scan de portas e serviços) | `CTF-LAB-Solutions/images/3-02-nmap-enum.png` | ✅ concluido |
| 13 | CTF/Remediação | Work principal: Vsftpd backdoor ANTES (vulnerável) | `CTF-LAB-Solutions/images/3-03-vsftpd-antes.png` | ✅ concluido |
| 14 | CTF/Remediação | Work principal: Vsftpd backdoor DEPOIS (hardening aplicado) | `CTF-LAB-Solutions/images/3-04-vsftpd-depois.png` | ✅ concluido |
| 15 | CTF/Remediação | Resultado/validação: DVWA SQLi bloqueado pelo WAF | `CTF-LAB-Solutions/images/3-05-dvwa-sqli-waf.png` | ✅ concluido |
| 16 | Compliance/GRC | Visão geral: Matriz de risco heatmap + mapeamento NIST/ISO/CIS | `Compliance-SEC-Corporation/docs/img/4-01-matriz-risco.png` | ✅ concluido |
| 17 | Compliance/GRC | Work principal: SoA ISO 27001 Anexo A com status | `Compliance-SEC-Corporation/docs/img/4-02-soa-iso.png` | ✅ concluido |
| 18 | Compliance/GRC | Work principal: Inventário de ativos com classificação CIA | `Compliance-SEC-Corporation/docs/img/4-03-inventario-cia.png` | ✅ concluido |
| 19 | Compliance/GRC | Work principal: Politicas aprovadas com versao/dono/revisao | `Compliance-SEC-Corporation/docs/img/4-04-politicas.png` | ✅ concluido |
| 20 | Compliance/GRC | Resultado/validação: Perfil NIST CSF 2.0 radar chart Atual vs Alvo | `Compliance-SEC-Corporation/docs/img/4-05-nist-csf-radar.png` | ✅ concluido |
| 21 | Defense in Depth | Visão geral: camadas de defesa (perímetro, rede, host, identidade, dados) | `Defense-in-Depth-Priority/images/5-01-topologia-did.png` | ✅ concluido |
| 22 | Defense in Depth | Work principal: Hardening Linux: SSH configurado | `Defense-in-Depth-Priority/images/5-02-ssh-hardening.png` | ✅ concluido |
| 23 | Defense in Depth | Work principal: Sysmon ativo no Linux | `Defense-in-Depth-Priority/images/5-03-sysmon-linux-ativo.png` | ✅ concluido |
| 24 | Defense in Depth | Work principal: login com MFA Duo | `Defense-in-Depth-Priority/images/5-04-mfa-duo.png` | ✅ concluido |
| 25 | Defense in Depth | Resultado/validação: volume LUKS2 ativo | `Defense-in-Depth-Priority/images/5-05-luks2-ativo.png` | ✅ concluido |

---

**Regras gerais:**
- Marque apenas após captura real em VM própria
- Sanitize: retângulo preto sólido (não blur) para IPs, usuários, senhas, chaves/tokens
- Use apenas IPs RFC1918 (192.168.1.0/24)
- Evidências reais — não invente saídas de teste
- Tracker oficial: `Solution/TRACKER_PRINTS.csv`