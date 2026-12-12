import re
import json
import urllib.request
from collections import defaultdict
from datetime import datetime

# Configurações de detecção
LOG_FILE = "auth_sample.log"
OUTPUT_JSON = "security_alerts.json"
MAX_FAILED_ATTEMPTS = 5  # Limite de tentativas antes de considerar ataque

def get_ip_geolocation(ip):
    """Consulta API gratuita para enriquecer o alerta com país e provedor do atacante."""
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,isp"
        req = urllib.request.urlopen(url, timeout=3)
        data = json.loads(req.read().decode("utf-8"))
        if data.get("status") == "success":
            return {"country": data.get("country", "Desconhecido"), "isp": data.get("isp", "Desconhecido")}
    except Exception:
        pass
    return {"country": "N/A", "isp": "N/A"}

def analyze_logs(file_path):
    """Lê o arquivo de log, extrai falhas de SSH e identifica padrões de força bruta."""
    failed_attempts = defaultdict(list)
    
    # Regex para capturar Data/Hora, Usuário e IP em falhas de autenticação SSH
    log_pattern = re.compile(
        r"^(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
    )

    print(f"[*] Iniciando análise de segurança no arquivo: {file_path}...\n")

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                match = log_pattern.search(line)
                if match:
                    timestamp, user, ip = match.groups()
                    failed_attempts[ip].append({"timestamp": timestamp, "user": user})
    except FileNotFoundError:
        print(f"[!] Erro: Arquivo '{file_path}' não encontrado.")
        return

    alerts = []

    for ip, attempts in failed_attempts.items():
        count = len(attempts)
        if count >= MAX_FAILED_ATTEMPTS:
            geo = get_ip_geolocation(ip)
            targeted_users = list(set(item["user"] for item in attempts))
            
            alert = {
                "alert_type": "SSH_BRUTE_FORCE",
                "severity": "HIGH",
                "detected_at": datetime.now().isoformat(),
                "attacker_ip": ip,
                "origin_country": geo["country"],
                "isp": geo["isp"],
                "failed_attempts_count": count,
                "targeted_users": targeted_users,
                "first_seen": attempts[0]["timestamp"],
                "last_seen": attempts[-1]["timestamp"],
                "mitigation_command": f"sudo ufw deny from {ip} to any port 22"
            }
            alerts.append(alert)

            # Exibe alerta no terminal
            print(f"[🚨 ALERTA CRÍTICO] Força Bruta Detectada!")
            print(f"    -> IP Atacante : {ip} ({geo['country']} - {geo['isp']})")
            print(f"    -> Tentativas  : {count} falhas")
            print(f"    -> Alvos       : {', '.join(targeted_users)}")
            print(f"    -> Bloqueio    : {alert['mitigation_command']}\n")

    if alerts:
        with open(OUTPUT_JSON, "w", encoding="utf-8") as json_file:
            json.dump(alerts, json_file, indent=4, ensure_ascii=False)
        print(f"[+] Relatório de incidentes salvo com sucesso em '{OUTPUT_JSON}'.")
    else:
        print("[✓] Nenhuma atividade de força bruta detectada.")

if __name__ == "__main__":
    analyze_logs(LOG_FILE)
