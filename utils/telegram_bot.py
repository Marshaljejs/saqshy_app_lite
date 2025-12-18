import requests
from config import TELEGRAM_CONFIG
from datetime import datetime


class TelegramNotifier:
    def __init__(self):
        self.bot_token = TELEGRAM_CONFIG['bot_token']
        self.chat_id = TELEGRAM_CONFIG['chat_id']
        self.enabled = TELEGRAM_CONFIG['enabled']
        self.base_url = f"https://api.telegram.org/bot{self.bot_token}"

    def send_message(self, text):
        if not self.enabled:
            return False

        try:
            url = f"{self.base_url}/sendMessage"
            payload = {
                'chat_id': self.chat_id,
                'text': text,
                'parse_mode': 'HTML'
            }
            response = requests.post(url, json=payload, timeout=10)
            return response.status_code == 200
        except Exception as e:
            print(f"Telegram қатесі: {e}")
            return False

    def send_attack_alert(self, attack_type, ip_address, severity, country="Unknown"):
        emoji = "🔴" if severity == "High" else "🟡" if severity == "Medium" else "🔵"

        message = f"""
{emoji} <b>SAQSHY ALERT</b>

<b>Атака:</b> {attack_type}
<b>IP:</b> <code>{ip_address}</code>
<b>Страна:</b> {country}
<b>Уровень:</b> {severity}
<b>Время:</b> {datetime.now().strftime('%H:%M:%S %d.%m.%Y')}

⚠️ Требуется внимание!
        """

        return self.send_message(message.strip())

    def send_ddos_alert(self, ip_address, request_count, country="Unknown"):
        message = f"""
🚨 <b>DDoS АТАКА ОБНАРУЖЕНА</b>

<b>IP:</b> <code>{ip_address}</code>
<b>Страна:</b> {country}
<b>Запросов:</b> {request_count}
<b>Время:</b> {datetime.now().strftime('%H:%M:%S %d.%m.%Y')}

⛔️ IP автоматически заблокирован
        """

        return self.send_message(message.strip())

    def send_daily_report(self, total_attacks, blocked_ips, top_attack):
        message = f"""
📊 <b>Ежедневный отчет SAQSHY</b>

<b>Всего атак:</b> {total_attacks}
<b>Заблокировано IP:</b> {blocked_ips}
<b>Главная угроза:</b> {top_attack}

<b>Дата:</b> {datetime.now().strftime('%d.%m.%Y')}
        """

        return self.send_message(message.strip())
telegram_notifier = TelegramNotifier()