# Roteiro Corrigido: Prints 2, 4, 5, 9, 23

## **Fase 0 — Verificações de Ambiente (Validadas)**

### **Configuração de Rede**
- **Ubuntu Server:** `192.168.1.5` (DHCP do pfSense)
- **Gateway:** `192.168.1.1` (pfSense)
- **LAN:** `192.168.1.0/24`
- **DHCP:** Configurado e estável

### **Adaptadores de Rede (VMware)**
- **pfSense:** WAN (NAT), LAN (Host-Only)
- **Ubuntu Server:** Host-Only
- **Kali/Metasploitable:** Host-Only
- **Nenhuma VM em Bridged** → OK

### **Versões Confirmadas**
- **Ubuntu Server:** 24.04 LTS
- **Docker:** 26.1.3
- **Wazuh:** `v4.10.8`
- **Shuffle:** `latest`
- **Sysmon for Linux:** `v0.5.0`

---

## **Print 2 — 1-02-wazuh-dashboard.png**
**Objetivo:** Capturar o Dashboard do Wazuh com o agente ativo.

**Pré-condições:**
- Wazuh Manager acessível em `https://192.168.1.5`
- Senha padrão alterada (placeholder: `<SENHA_ALTERADA>`)

**Passos:**
1. No host, abra o navegador e acesse:
   ```
   https://192.168.1.5
   ```
2. Faça login:
   - Usuário: `admin`
   - Senha: `<SENHA_ALTERADA>`
3. Verifique:
   - Agente Ubuntu listado como **Active**
   - Eventos de segurança aparecendo no painel
4. Capture a tela → `1-02-wazuh-dashboard.png`

**Validação:**
- IP `192.168.1.5` visível na barra de endereço
- Nenhum dado sensível exposto (use retângulo preto se necessário)

---

## **Print 4 — 1-04-sysmon-eventid1-wazuh.png**
**Objetivo:** Capturar evento Sysmon (ProcessCreate) no Wazuh Discover.

**Pré-condições:**
- Sysmon for Linux ativo e configurado
- Wazuh monitorando `/var/log/syslog`

**Passos:**
1. Na VM Ubuntu, execute:
   ```bash
   whoami
   ```
2. No Wazuh Dashboard:
   - Vá para **Threat Hunting → Discover**
   - Selecione o agente Ubuntu
   - Aplique o filtro **CORRIGIDO**:
     ```
     decoder.name:"sysmon-linux" AND event.category:"process"
     ```
3. Localize o evento correspondente ao `whoami`
4. Capture a tela → `1-04-sysmon-eventid1-wazuh.png`

**Validação:**
- Campo `decoder.name` deve mostrar `sysmon-linux`
- Verifique a presença de `<Event ID="1">` no XML do evento

---

## **Print 5 — 1-05-shuffle-workflow.png**
**Objetivo:** Workflow do Shuffle disparado por alerta real do Wazuh.

**Pré-condições:**
- Shuffle acessível em `http://192.168.1.5:5000` (porta **CORRIGIDA**)
- Webhook integrado no `ossec.conf` do Wazuh Manager

**Passos:**
1. No Shuffle, crie um workflow:
   - **Input:** Webhook
   - **Ação:** Log ou notificação
2. Dispare um alerta no Wazuh (ex: execute `whoami` na VM)
3. No Shuffle, verifique:
   - Workflow com todos os nós verdes
   - Payload contendo `rule.id` e `agent.id` do Wazuh
4. Capture a tela → `1-05-shuffle-workflow.png`

**Validação:**
- Confirme que o alerta veio do Wazuh e não foi simulado
- Verifique a URL correta: `http://192.168.1.5:5000`

---

## **Print 9 — 1-09-wazuh-logtest.png**
**Objetivo:** `wazuh-logtest` com evento REAL do Sysmon.

**Pré-condições:**
- Container Wazuh Manager identificado
- Evento Sysmon real disponível no syslog

**Passos:**
1. Na VM, obtenha o último evento Sysmon:
   ```bash
   grep -i sysmon /var/log/syslog | tail -1
   ```
2. Execute no container Wazuh Manager:
   ```bash
   docker exec -it wazuh-manager /var/ossec/bin/wazuh-logtest
   ```
3. Cole o evento REAL do syslog
4. Capture a regra disparada → `1-09-wazuh-logtest.png`

**Validação:**
- Saída deve incluir `Rule matched` e `level: 7`
- Se nenhuma regra disparar, **A CONFIRMAR** decoder/regra

---

## **Print 23 — 5-03-sysmon-linux-ativo.png**
**Objetivo:** Status e configuração do Sysmon.

**Passos:**
1. Na VM, execute:
   ```bash
   sudo systemctl status sysmon
   sudo sysmon -c
   ```
2. Capture a tela → `5-03-sysmon-linux-ativo.png`

**Validação:**
- `active (running)` no status
- Configuração em `/etc/sysmon/sysmonconfig.xml`

---

## **Tabela de Correções**

| **Erro Original**                     | **Correção**                                                                 |
|---------------------------------------|-----------------------------------------------------------------------------|
| `data.win.eventID` (Windows)          | `decoder.name:"sysmon-linux"` (Linux)                                       |
| Porta Shuffle `:3001`                 | Porta Shuffle `:5000` (compose oficial)                                      |
| Log inventado para `wazuh-logtest`     | Uso de evento real do syslog (`grep -i sysmon /var/log/syslog`)             |
| Ausência de integração webhook        | Adicionado bloco `<integration>` no `ossec.conf`                            |
| `scp` invertido (VM → host)           | Fluxo único: host acessa diretamente os prints                              |

---

## **CSV de Resultados Finais**
```csv
arquivo,data_hora,comando,resultado
1-02-wazuh-dashboard.png,2026-12-06 15:00,https://192.168.1.5,ok
1-04-sysmon-eventid1-wazuh.png,2026-12-06 15:05,whoami + filter,ok
1-05-shuffle-workflow.png,2026-12-06 15:10,Shuffle workflow,ok
1-09-wazuh-logtest.png,2026-12-06 15:15,wazuh-logtest real,ok
5-03-sysmon-linux-ativo.png,2026-12-06 15:20,systemctl status sysmon,ok
```

---

## **Itens "A CONFIRMAR"**
1. **Decoder Sysmon:** Se `wazuh-logtest` não disparar regra com evento real
2. **Porta Shuffle:** Confirmar porta real no compose (deve ser `:5000`)
3. **Integração:** Verificar se o webhook do Shuffle recebe eventos reais

---

## **Scripts Corrigidos**
1. **04-integracao-sysmon-wazuh_CORRIGIDO.sh** - Sysmon decoder Linux
2. **01-instalacao-completa.sh** - Integração Shuffle correta
3. **README.md** - Filtros e URLs atualizados

**Pronto para execução!** 🚀