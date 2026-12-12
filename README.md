# 🛡️ SSH Brute-Force Detector & Incident Responder

Ferramenta de defesa cibernética (Blue Team) desenvolvida em Python para analisar logs de autenticação Linux (`auth.log`), detectar ataques de força bruta em tempo real, enriquecer os dados com inteligência de ameaças (Geolocalização/ISP) e gerar regras de mitigação automática para firewall.

## 🎯 Objetivo do Projeto
Simular o comportamento de um **SIEM (Security Information and Event Management)** leve, automatizando a triagem de incidentes de segurança e reduzindo o tempo de resposta (MTTR) contra tentativas de invasão via protocolo SSH.

## ⚙️ Funcionalidades
- **Análise via Regex:** Extração precisa de timestamps, usuários alvo e endereços IP de origem.
- **Detecção Comportamental:** Identifica IPs que ultrapassam o limite seguro de falhas de autenticação.
- **Threat Intelligence:** Consulta automatizada via API para identificar o país e o provedor (ISP) do atacante.
- **Resposta a Incidentes:** Gera o comando exato de bloqueio (`UFW`) e exporta um relatório estruturado em **JSON** pronto para integração com outras ferramentas.

## 🚀 Como Executar

1. Clone o repositório:
```bash
git clone https://github.com/Zael85/ssh-bruteforce-detector.git
cd ssh-bruteforce-detector
```

2. Execute o script (não requer bibliotecas externas, apenas Python 3.8+):
```bash
python detector.py
```
### Uso em Servidores Linux Reais
Para monitorar ataques reais em um servidor Ubuntu ou Debian, altere a variável `LOG_FILE` no início do arquivo `detector.py`:

```python
LOG_FILE = "/var/log/auth.log"
```

## 🖥️ Demonstração em Execução
<img width="736" height="682" alt="image" src="https://github.com/user-attachments/assets/9c6e2d18-4551-40ae-80d7-9084c1378d24" />

## 📊 Exemplo de Saída (Relatório JSON)

Quando um ataque é detectado, o sistema gera automaticamente o arquivo `security_alerts.json`:

```json
[
    {
        "alert_type": "SSH_BRUTE_FORCE",
        "severity": "HIGH",
        "attacker_ip": "185.220.101.4",
        "origin_country": "Germany",
        "failed_attempts_count": 6,
        "targeted_users": ["root", "admin", "postgres", "ubuntu"],
        "mitigation_command": "sudo ufw deny from 185.220.101.4 to any port 22"
    }
]
```

## 🔗 Ecossistema de Segurança
Este projeto faz parte do meu portfólio de defesa cibernética, complementando meu [Monitor de Integridade de Arquivos (FIM) com SHA-256](#).
