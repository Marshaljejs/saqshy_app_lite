import re
from collections import defaultdict
from datetime import datetime


class LogAnalyzer:
    def __init__(self):
        self.log_pattern = re.compile(
            r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]+)"\s+(?P<status>\d{3})'
        )

        # Сигнатуры атак (упрощенная версия)
        self.attack_patterns = {
            "SQL Injection": [
                r"'.*OR.*'", r"UNION.*SELECT", r"DROP.*TABLE",
                r"--", r"information_schema"
            ],
            "XSS Attack": [
                r"<script", r"javascript:", r"onerror=",
                r"alert\(", r"<iframe"
            ],
            "Path Traversal": [
                r"\.\./", r"/etc/passwd", r"C:\\Windows",
                r"\.\.\\", r"%2e%2e"
            ],
            "Command Injection": [
                r";ls", r"\|cat", r"&whoami", r";rm",
                r"\$\(", r"`"
            ]
        }

    def parse_log_line(self, line):
        """Парсинг одной строки лога"""
        match = self.log_pattern.match(line.strip())
        if match:
            return match.groupdict()
        return None

    def detect_attack_type(self, request):
        """Определить тип атаки"""
        request_upper = request.upper()

        for attack_type, patterns in self.attack_patterns.items():
            for pattern in patterns:
                if re.search(pattern, request_upper, re.IGNORECASE):
                    return attack_type

        return None

    def analyze_file(self, file_content):
        """Полный анализ файла логов"""
        lines = file_content.decode('utf-8', errors='ignore').split('\n')

        results = {
            "total_lines": 0,
            "parsed_lines": 0,
            "attacks_found": 0,
            "unique_ips": set(),
            "attack_types": defaultdict(int),
            "status_codes": defaultdict(int),
            "ip_requests": defaultdict(int),
            "attacks_details": [],
            "suspicious_ips": []
        }

        for line in lines:
            if not line.strip():
                continue

            results["total_lines"] += 1

            parsed = self.parse_log_line(line)
            if not parsed:
                continue

            results["parsed_lines"] += 1

            ip = parsed['ip']
            request = parsed['request']
            status = parsed['status']

            results["unique_ips"].add(ip)
            results["ip_requests"][ip] += 1
            results["status_codes"][status] += 1

            # Проверка на атаки
            attack_type = self.detect_attack_type(request)

            if attack_type:
                results["attacks_found"] += 1
                results["attack_types"][attack_type] += 1

                results["attacks_details"].append({
                    "ip": ip,
                    "attack_type": attack_type,
                    "request": request[:100],  # Первые 100 символов
                    "status": status,
                    "timestamp": parsed.get('timestamp', 'Unknown')
                })

            # Проверка на подозрительные запросы (много 4xx ошибок)
            if status.startswith('4') and results["ip_requests"][ip] > 10:
                if ip not in results["suspicious_ips"]:
                    results["suspicious_ips"].append(ip)

        # DDoS детекция (много запросов с одного IP)
        for ip, count in results["ip_requests"].items():
            if count > 50:
                results["attacks_details"].append({
                    "ip": ip,
                    "attack_type": "Potential DDoS",
                    "request": f"{count} requests from same IP",
                    "status": "N/A",
                    "timestamp": "N/A"
                })
                results["attack_types"]["Potential DDoS"] += 1
                results["attacks_found"] += 1

        # Конвертация set в list для JSON
        results["unique_ips"] = list(results["unique_ips"])
        results["attack_types"] = dict(results["attack_types"])
        results["status_codes"] = dict(results["status_codes"])

        # Топ 10 атакующих IP
        top_ips = sorted(
            results["ip_requests"].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        results["top_attacking_ips"] = [
            {"ip": ip, "requests": count}
            for ip, count in top_ips
        ]

        return results

    def generate_summary(self, results):
        """Генерация текстового отчета"""
        summary = f"""


📊 СТАТИСТИКА:
  • Всего строк: {results['total_lines']}
  • Обработано: {results['parsed_lines']}
  • Уникальных IP: {len(results['unique_ips'])}
  • Найдено атак: {results['attacks_found']}

🔴 АТАКИ ПО ТИПАМ:
"""

        for attack_type, count in sorted(
                results['attack_types'].items(),
                key=lambda x: x[1],
                reverse=True
        ):
            summary += f"  • {attack_type}: {count}\n"

        summary += f"\n⚠️ ПОДОЗРИТЕЛЬНЫЕ IP:\n"
        for ip in results['suspicious_ips'][:10]:
            summary += f"  • {ip}\n"

        summary += f"\n📈 TOP АТАКУЮЩИЕ IP:\n"
        for item in results['top_attacking_ips'][:5]:
            summary += f"  • {item['ip']}: {item['requests']} запросов\n"

        summary += "\n═══════════════════════════════════════════════════"

        return summary


# Глобальный экземпляр
log_analyzer = LogAnalyzer()