import re
import time
import sys
import os
from collections import defaultdict, deque
from colorama import init, Fore

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.append(parent_dir)

from analyzer.detectors import AttackDetector
from analyzer.aggregator import Aggregator
from database.queries import insert_log, insert_alert, insert_to_blacklist
from config import ALERT_CONFIG, SECURITY_CONFIG

# Импорт утилит
try:
    from utils.email_sender import send_alert_email

    EMAIL_ENABLED = ALERT_CONFIG['email_enabled']
except ImportError:
    EMAIL_ENABLED = False

try:
    from utils.telegram_bot import telegram_notifier

    TELEGRAM_ENABLED = ALERT_CONFIG['telegram_enabled']
except ImportError:
    TELEGRAM_ENABLED = False

try:
    from utils.geo_lookup import geo_lookup

    GEO_ENABLED = True
except ImportError:
    GEO_ENABLED = False

try:
    from utils.firewall_manager import firewall_manager

    FIREWALL_ENABLED = True
except ImportError:
    FIREWALL_ENABLED = False

try:
    from utils.threat_intel import threat_intel

    THREAT_INTEL_ENABLED = True
except ImportError:
    THREAT_INTEL_ENABLED = False

init(autoreset=True)

LOG_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]+)"\s+(?P<status>\d{3})'
)

ALERT_COOLDOWN = {}
COOLDOWN_SECONDS = ALERT_CONFIG['cooldown_seconds']


def should_send_alert(ip, threat_type):
    key = f"{ip}:{threat_type}"
    current_time = time.time()

    if key in ALERT_COOLDOWN:
        if current_time - ALERT_COOLDOWN[key] < COOLDOWN_SECONDS:
            return False

    ALERT_COOLDOWN[key] = current_time
    return True


def parse_line(line):
    match = LOG_PATTERN.match(line)
    if match:
        return match.groupdict()
    return None


def process_line_realtime(line, detector, aggregator, ip_counts, db_queue, blocked_ips):
    line = line.strip()
    if not line:
        return

    result = parse_line(line)
    if not result or not result.get('ip') or not result.get('status'):
        return

    ip = result['ip']
    request = result['request']
    status = int(result['status'])
    user_agent = result.get('user_agent', '')

    country = "Unknown"
    if GEO_ENABLED:
        geo_data = geo_lookup.lookup(ip)
        country = geo_data['country']

    # Threat Intelligence check
    if THREAT_INTEL_ENABLED and should_send_alert(ip, "threat_check"):
        threat_data = threat_intel.check_ip_reputation(ip)
        if threat_data['is_malicious'] and threat_data['abuse_score'] > 80:
            print(f"{Fore.MAGENTA} Известный вредонос IP: {ip} (Score: {threat_data['abuse_score']}){Fore.RESET}")

    log_data = {
        'ip': ip,
        'request': request,
        'status': status,
        'user_agent': user_agent,
        'country': country
    }

    log_id = insert_log(ip, request, status, user_agent)

    ip_counts[ip] += 1
    count = ip_counts[ip]

    threat = None
    threat_severity = "Medium"

    # === DDoS DETECTION ===
    if count > SECURITY_CONFIG['auto_block_threshold']:
        if count % 25 == 1 or count == SECURITY_CONFIG['auto_block_threshold'] + 1:
            print(f"{Fore.RED} DDoS АТАКА: {ip} ({country}) - Запросов: {count}{Fore.RESET}")
            threat = "DDoS Attack"
            threat_severity = "High"

            # Автоблокировка
            if FIREWALL_ENABLED and SECURITY_CONFIG['auto_block_enabled'] and ip not in blocked_ips:
                success, msg = firewall_manager.block_ip(ip)
                if success:
                    blocked_ips.add(ip)
                    insert_to_blacklist(ip, f"DDoS Attack - {count} requests", user_id=1)
                    print(f"{Fore.RED} IP ЗАБЛОКИРОВАН: {ip}{Fore.RESET}")

            # Email уведомление
            if EMAIL_ENABLED and should_send_alert(ip, "DDoS"):
                try:
                    send_alert_email("aitu37628@gmail.com", "DDoS Attack", ip, "High")
                except Exception as e:
                    print(Fore.YELLOW + f"Email ошибка: {e}")

            # Telegram уведомление
            if TELEGRAM_ENABLED and should_send_alert(ip, "DDoS_telegram"):
                try:
                    telegram_notifier.send_ddos_alert(ip, count, country)
                except Exception as e:
                    print(Fore.YELLOW + f"Telegram ошибка: {e}")

    # === ATTACK DETECTION ===
    if not threat:
        threat = detector.check(log_data)

    if threat:
        print(f"{Fore.RED} АТАКА: {threat} | IP: {ip} ({country}) | {request[:60]}{Fore.RESET}")
        aggregator.add_alert(threat)

        if log_id:
            insert_alert(log_id, threat, threat_severity, ip)
            print(f"{Fore.GREEN} Атака сохранена в БД: {threat}{Fore.RESET}")
        else:
            print(f"{Fore.YELLOW}  Не удалось сохранить атаку (нет log_id){Fore.RESET}")

        # Email уведомление
        if EMAIL_ENABLED and should_send_alert(ip, threat):
            try:
                send_alert_email("aitu37628@gmail.com", threat, ip, "High")
            except Exception as e:
                print(Fore.YELLOW + f"Email ошибка: {e}")

        # Telegram уведомление
        if TELEGRAM_ENABLED and should_send_alert(ip, f"{threat}_telegram"):
            try:
                telegram_notifier.send_attack_alert(threat, ip, "High", country)
            except Exception as e:
                print(Fore.YELLOW + f"Telegram ошибка: {e}")


def flush_db_queue(db_queue):
    if not db_queue:
        return

    batch = []
    while db_queue and len(batch) < 50:
        batch.append(db_queue.popleft())

    try:
        for ip, request, status in batch:
            log_id = insert_log(ip, request, status)
    except Exception as e:
        print(Fore.YELLOW + f"БД ошибка: {e}")


def main():
    ip_counts = defaultdict(int)
    detector = AttackDetector()
    aggregator = Aggregator()
    db_queue = deque()
    blocked_ips = set()
    path = os.path.join(current_dir, "access.log")

    print(Fore.GREEN + "=" * 60)
    print(Fore.GREEN + "   SAQSHY LITE - Advanced Security Monitoring System")
    print(Fore.GREEN + "=" * 60)
    print(Fore.YELLOW + f"\n Файл: {path}")
    print(Fore.CYAN + f" GeoIP: {'Включен' if GEO_ENABLED else 'Отключен'}")
    print(Fore.CYAN + f" Email: {'Включен' if EMAIL_ENABLED else 'Отключен'}")
    print(Fore.CYAN + f" Telegram: {'Включен' if TELEGRAM_ENABLED else 'Отключен'}")
    print(Fore.CYAN + f" Auto-block: {'Включен' if FIREWALL_ENABLED else 'Отключен'}")
    print(Fore.CYAN + f" Threat Intel: {'Включен' if THREAT_INTEL_ENABLED else 'Отключен'}")
    print(Fore.GREEN + "=" * 60 + "\n")

    if not os.path.exists(path):
        print(Fore.RED + "  Файл не найден!")
        return

    try:
        with open(path, "r", encoding='utf-8', buffering=8192) as file:
            print(Fore.CYAN + " Мониторинг начат...\n")

            line_count = 0
            last_db_flush = time.time()

            while True:
                line = file.readline()

                if not line:
                    if time.time() - last_db_flush > 1.0:
                        flush_db_queue(db_queue)
                        last_db_flush = time.time()

                    time.sleep(0.05)
                    continue

                process_line_realtime(line, detector, aggregator, ip_counts, db_queue, blocked_ips)
                line_count += 1

                if line_count % 20 == 0 or time.time() - last_db_flush > 0.5:
                    flush_db_queue(db_queue)
                    last_db_flush = time.time()

                if len(ip_counts) > 10000:
                    ip_counts = defaultdict(int, {k: v for k, v in ip_counts.items() if v > 5})

                if line_count % 1000 == 0 and len(ALERT_COOLDOWN) > 1000:
                    ALERT_COOLDOWN.clear()

    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW} Мониторинг остановлен{Fore.RESET}")
        flush_db_queue(db_queue)
        aggregator.print_report()

        print(f"\n{Fore.CYAN}  Заблокировано IP: {len(blocked_ips)}{Fore.RESET}")
        if blocked_ips:
            for ip in list(blocked_ips)[:10]:
                print(f"   {ip}")

    except Exception as e:
        print(f"{Fore.RED} Критическая ошибка: {e}{Fore.RESET}")


if __name__ == "__main__":
    main()