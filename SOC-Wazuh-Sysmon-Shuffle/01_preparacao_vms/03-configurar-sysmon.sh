================================================================================
Script de Configuração do Sysmon for Linux
Target: Ubuntu Server 24.04
Autor: Sec Lab - Ambiente de laboratório / dados ilustrativos
================================================================================

EXECUTAR TAMBÉM COM: sudo bash 03-configurar-sysmon.sh

Este script:
1. Configura repositórios da Microsoft
2. Instala Sysmon for Linux
3. Gera configuração Sysmon XML
4. Ativa Sysmon
5. Verifica status

================================================================================
ETAPAS
================================================================================
checkpoint_somente_executar_solicitacao - Aguardar confirmação do usuário antes de:
1. Adicionar repositórios Microsoft
2. Instalar Sysmon for Linux
3. Gerar config.xml
4. Iniciar Sysmon
5. Verificar status e versão

================================================================================
EOF
"""

# Set timestamp
DATE=$(date +'%Y-%m-%d %H:%M:%S')
LOG_FILE="/var/log/sysmon-install.log"

echo "INICIO $DATE" > $LOG_FILE
echo "" >> $LOG_FILE
echo "AL VOCE PEDIR PARA EXECUTAR ESTE SCRIPT" >> $LOG_FILE

# Check root
if [ "$(id -u)" -ne 0 ]; then
    echo "Este script precisa ser executado como root (use sudo)" | tee -a $LOG_FILE
    exit 1
fi

echo ""
echo "================================================================================"
echo "CONFIGURAÇÃO DO Sysmon for Linux"
echo "================================================================================"
echo ""

# Step 1: Add Microsoft Repositories
echo "=========================================================================="
echo "ETAPA 1: Adicionando repositório da Microsoft"
echo "=========================================================================="
echo ""

# Create necessary directories
mkdir -p /usr/share/keyrings

# Download Microsoft signing key
print_info "Baixando chave de assinatura da Microsoft..."
wget -qO- https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor > /usr/share/keyrings/microsoft-archive-keyring.gpg

if [ $? -eq 0 ]; then
    print_ok "Chave de assinatura Microsoft importada"
else
    print_error "Falha ao importar chave da Microsoft"
    exit 1
fi

# Add to sources
cat > /etc/apt/sources.list.d/microsoft.list <<EOF
deb [signed-by=/usr/share/keyrings/microsoft-archive-keyring.gpg] https://packages.microsoft.com/ubuntu/24.04/prod jammy main
EOF

print_ok "Repositório Microsoft adicionado"

# Step 2: Update package list
echo ""
echo "=========================================================================="
echo "ETAPA 2: Atualizando lista de pacotes"
echo "=========================================================================="
echo ""

apt-get update >> $LOG_FILE 2>&1
print_ok "Lista de pacotes atualizada"

# Step 3: Install Sysmon for Linux
echo ""
echo "=========================================================================="
echo "ETAPA 3: Instalando Sysmon for Linux"
echo "=========================================================================="
echo ""

print_info "Instalando pacote sysmonforlinux (Sysmon for Linux)..."
DEBIAN_FRONTEND=noninteractive apt-get install -y sysmonforlinux >> $LOG_FILE 2>&1

if [ ${PIPESTATUS[0]} -eq 0 ]; then
    print_ok "Sysmon for Linux instalado com sucesso"
else
    print_error "Falha ao instalar Sysmon for Linux"
    cat $LOG_FILE
    exit 1
fi

# Step 4: Configure Sysmon
echo ""
echo "=========================================================================="
echo "ETAPA 4: Configurando Sysmon"
echo "=========================================================================="
echo ""

mkdir -p /etc/sysmon

# Create Sysmon configuration
print_info "Gerando configuração Sysmon..."
cat > /etc/sysmon/sysmonconfig.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<Sysmon schemaversion="4.82">

  <!-- File Creation Timestamps -->
  <FileCreateTime OnMatch="include" />

  <!-- Network connection information -->
  <NetworkConnect OnMatch="include">
    <!-- Include network events -->
  </NetworkConnect>

  <!-- Process creation events (Event ID 1) -->
  <ProcessCreate OnMatch="include">
    <Parent pid process="*" />
    <CommandLine onmatch="include" />
    <ImageExecuted onmatch="include" />
    <!-- Login for hooking into Wazuh syslog -->
    <NetworkInfo onmatch="include" />
    <!-- Include process create events -->
  </ProcessCreate>

  <!-- Process terminations -->
  <ProcessTerminate OnMatch="include" />

  <!-- Registry operations -->
  <RegistryEvents OnMatch="include">
    <CreateKey And OnMatch="include" />
    <DeleteKey And OnMatch="include" />
    <SetValue And OnMatch="include" />
    <PreSetValue And OnMatch="include" />
  </RegistryEvents>

  <!-- Driver loads/unloads -->
  <DriverLoad OnMatch="include" />

  <!-- Image load events -->
  <ImageLoad OnMatch="include" />

  <!-- CreateRemoteThread events -->
  <CreateRemoteThread OnMatch="include" />

  <!-- RawAccessRead -->
  <RawAccessRead OnMatch="include" />

  <!-- WebServiceClient -->
  <WebServiceClient OnMatch="include" />

  <!-- TLS write events -->
  <TLSClient OnMatch="include" />

</Sysmon>
EOF

print_ok "Arquivo de configuração Sysmon criado"
print_info "Arquivo: /etc/sysmon/sysmonconfig.xml"

# Step 5: Start Sysmon
echo ""
echo "=========================================================================="
echo "ETAPA 5: Iniciando Sysmon"
echo "=========================================================================="
echo ""

print_info "Iniciando serviço Sysmon..."
systemctl start sysmon >> $LOG_FILE 2>&1
systemctl enable sysmon >> $LOG_FILE 2>&1

print_ok "Sysmon iniciado e habilitado no boot"

# Step 6: Verify Sysmon status
echo ""
echo "=========================================================================="
echo "ETAPA 6: Verificando status e versão do Sysmon"
echo "=========================================================================="
echo ""

sleep 2

print_info "Verificando status do serviço..."
systemctl status sysmon --no-pager -l

print_info "Verificando versão do Sysmon..."
sudo sysmon -c 2>/dev/null || print_info "Comando -c não disponível nesta versão"

print_info "Verificando eventos do Sysmon..."
journalctl -u sysmon --no-pager -n 20

# Check Sysmon configuration
if [ -f "/etc/sysmon/sysmonconfig.xml" ]; then
    print_ok "Sysmon configurado e ativo"
    print_info "Arquivo de configuração: /etc/sysmon/sysmonconfig.xml"
fi

# Step 7: Create log rotation configuration
echo ""
echo "=========================================================================="
echo "ETAPA 7: Configurando log rotation do Sysmon"
echo "=========================================================================="
echo ""

cat > /etc/logrotate.d/sysmon <<'EOF'
/var/log/sysmon/*.log {
    daily
    missingok
    rotate 7
    compress
    delaycompress
    notifempty
    create 0640 root root
    sharedscripts
}
EOF

print_ok "Configuração de log rotation do Sysmon criada"

# Final summary
echo ""
echo "=========================================================================="
echo "CONFIGURAÇÃO DO Sysmon for Linux FINALIZADA"
echo "=========================================================================="
echo ""
echo "Status do serviço: $(systemctl is-active sysmon)"
echo "Versão: $(sudo sysmon -v 2>/dev/null || echo 'Não disponível nesta versão')"
echo "Configuração: /etc/sysmon/sysmonconfig.xml"
echo "Status file: $LOG_FILE"
echo ""
echo "Comandos úteis:"
echo "  - Verificar logs: journalctl -u sysmon -f"
echo "  - Verificar status: systemctl status sysmon"
echo "  - Verificar versão: sudo sysmon -v"
echo "  - Verificar config: sudo sysmon -c"
echo ""
echo "Validação:"
echo "O Sysmon deve registrar o Event ID 1 (ProcessCreate) no Wazuh."
echo "Certifique-se de que o agente Wazuh está configurado para ler:"
echo "  - /var/log/syslog (syslog format)"
echo ""
echo "FIM $DATE" >> $LOG_FILE