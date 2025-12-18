import os

# === DATABASE CONFIG ===
DB_CONFIG = {
    'dbname': 'saqshy',
    'user': 'postgres',
    'password': '0770',
    'host': 'localhost',
    'port': '5432'
}

# === EMAIL CONFIG ===
EMAIL_CONFIG = {
    'smtp_server': 'smtp.gmail.com',
    'smtp_port': 587,
    'sender_email': 'aitu37628@gmail.com',
    'sender_password': 'wnapkbuquwlswjlj'
}

# === TELEGRAM CONFIG ===
TELEGRAM_CONFIG = {
    'bot_token': '8445032048:AAEicDxboRDZGcgrGgbkMAzM8K2XbDz0JUc',  # Получить у @BotFather
    'chat_id': '1341658264',  # Ваш Telegram ID
    'enabled': True # Включить после настройки
}


# === SECURITY CONFIG ===
SECURITY_CONFIG = {
    'auto_block_enabled': True,
    'auto_block_threshold': 50,  # Количество атак до блокировки
    'session_timeout_minutes': 30,
    'max_login_attempts': 5,
    'block_duration_hours': 24
}

# === ALERT CONFIG ===
ALERT_CONFIG = {
    'email_enabled': True,
    'telegram_enabled': TELEGRAM_CONFIG['enabled'],
    'sound_enabled': True,
    'cooldown_seconds': 60
}

# === BACKUP CONFIG ===
BACKUP_CONFIG = {
    'enabled': True,
    'backup_dir': 'backups',
    'backup_interval_hours': 24,
    'keep_backups': 7  # Хранить 7 последних бэкапов
}

# === API CONFIG ===
API_CONFIG = {
    'enabled': True,
    'host': '0.0.0.0',
    'port': 8000,
    'api_keys': {
        'default': 'saqshy-api-key-2024'
    }
}

THREAT_INTEL_CONFIG = {
    'abuseipdb_api_key': '',
    'enabled': False
}

# === PATHS ===
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, 'data')
BACKUP_DIR = os.path.join(BASE_DIR, 'backups')
REPORTS_DIR = os.path.join(BASE_DIR, 'reports')
UPLOADS_DIR = os.path.join(BASE_DIR, 'uploads')

# Создать папки если не существуют
for directory in [DATA_DIR, BACKUP_DIR, REPORTS_DIR, UPLOADS_DIR]:
    os.makedirs(directory, exist_ok=True)