import flet as ft
import hashlib
import os
import sys
import re
from datetime import datetime, timedelta
from collections import defaultdict
from utils.report_generator import report_generator
from utils.backup_manager import backup_manager
from analyzer.detectors import AttackDetector
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)
try:
    from database.db import get_connection, login_user, register_user
    from database.queries import (get_stats, get_recent_attacks, get_top_attacking_ips,
                                  get_attack_types_distribution, get_all_logs, get_all_alerts,
                                  get_blacklist, insert_to_blacklist, remove_from_blacklist)

    DB_AVAILABLE = True
except:
    DB_AVAILABLE = False
# Словарь мультиязычность
TRANSLATIONS = {
    "ru": {
        "app_title": "SAQSHY", "app_subtitle": "Система безопасности",
        "login": "Войти", "register": "Регистрация", "username": "Имя пользователя",
        "password": "Пароль", "email": "Email", "confirm_password": "Подтвердите пароль",
        "welcome": "Добро пожаловать", "welcome_back": "С возвращением",
        "dashboard": "Главная", "attacks": "Атаки", "logs": "Логи",
        "blacklist": "Чёрный список",
        "alerts": "Уведомления", "reports": "Отчёты",
        "settings": "Настройки", "admin_panel": "Админ панель",
        "log_analyzer": "Анализатор", "logout": "Выйти", "search": "Поиск...",
        "total_attacks": "Всего атак", "blocked_ips": "Заблокировано IP",
        "uptime": "Аптайм", "processed_logs": "Обработано логов",
        "attack_types": "Типы атак", "recent_attacks": "Последние атаки",
        "top_attackers": "Топ атакующих", "view_all": "Смотреть все",
        "type": "Тип", "ip_address": "IP адрес", "severity": "Уровень",
        "status": "Статус", "time": "Время", "country": "Страна",
        "refresh": "Обновить", "back": "Назад",
        "no_data": "Нет данных", "no_attacks_found": "Атаки не найдены",
        "add": "Добавить", "remove": "Удалить", "cancel": "Отмена",
        "reason": "Причина", "add_to_blacklist": "Добавить в ЧС",
        "all_logs": "Все логи", "request": "Запрос", "timestamp": "Время",
        "live": "LIVE", "stable": "Стабильно", "system_status": "Статус системы",
        "dark_mode": "Тёмная тема", "light_mode": "Светлая тема",
        "language": "Язык", "theme": "Тема",
        "main": "ОСНОВНОЕ", "security": "БЕЗОПАСНОСТЬ", "system": "СИСТЕМА",
        "no_account": "Нет аккаунта?", "have_account": "Уже есть аккаунт?",
        "create_account": "Создать аккаунт", "sign_in": "Войти",
        "enter_credentials": "Введите данные для входа",
        "fill_all_fields": "Заполните все поля",
        "passwords_not_match": "Пароли не совпадают",
        "registration_success": "Регистрация успешна!",
        "wrong_credentials": "Неверный логин или пароль",
        "users": "Пользователи", "database": "База данных",
        "attacks_by_country": "Атаки по странам", "requests": "Запросов",
        "blocked": "Заблокирован", "unblock": "Разблокировать",
        "high": "Высокий", "medium": "Средний", "low": "Низкий",
        "generate_report": "Создать отчёт", "export_pdf": "Экспорт PDF",
        "daily_report": "Дневной", "weekly_report": "Недельный", "monthly_report": "Месячный",
        "online": "Онлайн", "offline": "Оффлайн", "active": "Активен",
        "notifications": "Уведомления", "telegram_notifications": "Telegram",
        "email_notifications": "Email", "enabled": "Включено", "disabled": "Отключено",
        "drop_file": "Перетащите файл", "or": "или", "select_file": "Выбрать файл",
        "analysis_result": "Результат анализа", "total_lines": "Строк",
        "attacks_found": "Атак", "unique_ips": "IP адресов",
    },
    "en": {
        "app_title": "SAQSHY", "app_subtitle": "Security System",
        "login": "Login", "register": "Register", "username": "Username",
        "password": "Password", "email": "Email", "confirm_password": "Confirm Password",
        "welcome": "Welcome", "welcome_back": "Welcome back",
        "dashboard": "Dashboard", "attacks": "Attacks", "logs": "Logs",
        "blacklist": "Blacklist",
        "alerts": "Alerts", "reports": "Reports",
        "settings": "Settings", "admin_panel": "Admin Panel",
        "log_analyzer": "Analyzer", "logout": "Logout", "search": "Search...",
        "total_attacks": "Total Attacks", "blocked_ips": "Blocked IPs",
        "uptime": "Uptime", "processed_logs": "Processed Logs",
        "attack_types": "Attack Types", "recent_attacks": "Recent Attacks",
        "top_attackers": "Top Attackers", "view_all": "View All",
        "type": "Type", "ip_address": "IP Address", "severity": "Severity",
        "status": "Status", "time": "Time", "country": "Country",
        "refresh": "Refresh", "back": "Back",
        "no_data": "No data", "no_attacks_found": "No attacks found",
        "add": "Add", "remove": "Remove", "cancel": "Cancel",
        "reason": "Reason", "add_to_blacklist": "Add to Blacklist",
        "all_logs": "All Logs", "request": "Request", "timestamp": "Timestamp",
        "live": "LIVE", "stable": "Stable", "system_status": "System Status",
        "dark_mode": "Dark Mode", "light_mode": "Light Mode",
        "language": "Language", "theme": "Theme",
        "main": "MAIN", "security": "SECURITY", "system": "SYSTEM",
        "no_account": "No account?", "have_account": "Have account?",
        "create_account": "Create Account", "sign_in": "Sign In",
        "enter_credentials": "Enter your credentials",
        "fill_all_fields": "Fill all fields",
        "passwords_not_match": "Passwords don't match",
        "registration_success": "Registration successful!",
        "wrong_credentials": "Wrong credentials",
        "users": "Users", "database": "Database",
        "attacks_by_country": "Attacks by Country", "requests": "Requests",
        "blocked": "Blocked", "unblock": "Unblock",
        "high": "High", "medium": "Medium", "low": "Low",
        "generate_report": "Generate Report", "export_pdf": "Export PDF",
        "daily_report": "Daily", "weekly_report": "Weekly", "monthly_report": "Monthly",
        "online": "Online", "offline": "Offline", "active": "Active",
        "notifications": "Notifications", "telegram_notifications": "Telegram",
        "email_notifications": "Email", "enabled": "Enabled", "disabled": "Disabled",
        "drop_file": "Drop file here", "or": "or", "select_file": "Select File",
        "analysis_result": "Analysis Result", "total_lines": "Lines",
        "attacks_found": "Attacks", "unique_ips": "IPs",
    },
    "kk": {
        "app_title": "SAQSHY", "app_subtitle": "Қауіпсіздік жүйесі",
        "login": "Кіру", "register": "Тіркелу", "username": "Қолданушы аты",
        "password": "Құпиясөз", "email": "Электрондық пошта", "confirm_password": "Құпиясөзді растау",
        "welcome": "Қош келдіңіз", "welcome_back": "Қайта келдіңіз",
        "dashboard": "Басты бет", "attacks": "Шабуылдар", "logs": "Логтар",
        "blacklist": "Қара тізім",
        "alerts": "Ескертулер", "reports": "Есептер",
        "settings": "Баптаулар", "admin_panel": "Админ панелі",
        "log_analyzer": "Талдаушы", "logout": "Шығу", "search": "Іздеу...",
        "total_attacks": "Барлық шабуылдар", "blocked_ips": "Бұғатталған IP",
        "uptime": "Жұмыс уақыты", "processed_logs": "Өңделген логтар",
        "attack_types": "Шабуыл түрлері", "recent_attacks": "Соңғы шабуылдар",
        "top_attackers": "Топ шабуылшылар", "view_all": "Барлығын көру",
        "type": "Түрі", "ip_address": "IP мекенжайы", "severity": "Деңгейі",
        "status": "Күйі", "time": "Уақыты", "country": "Ел",
        "refresh": "Жаңарту", "back": "Артқа",
        "no_data": "Деректер жоқ", "no_attacks_found": "Шабуылдар табылмады",
        "add": "Қосу", "remove": "Жою", "cancel": "Болдырмау",
        "reason": "Себебі", "add_to_blacklist": "Қара тізімге қосу",
        "all_logs": "Барлық логтар", "request": "Сұраныс", "timestamp": "Уақыт белгісі",
        "live": "LIVE", "stable": "Тұрақты", "system_status": "Жүйе күйі",
        "dark_mode": "Қараңғы режим", "light_mode": "Жарық режим",
        "language": "Тіл", "theme": "Тақырып",
        "main": "НЕГІЗГІ", "security": "ҚАУІПСІЗДІК", "system": "ЖҮЙЕ",
        "no_account": "Аккаунт жоқ па?", "have_account": "Аккаунт бар ма?",
        "create_account": "Аккаунт жасау", "sign_in": "Кіру",
        "enter_credentials": "Кіру үшін деректерді енгізіңіз",
        "fill_all_fields": "Барлық өрістерді толтырыңыз",
        "passwords_not_match": "Құпиясөздер сәйкес келмейді",
        "registration_success": "Тіркелу сәтті!",
        "wrong_credentials": "Қате логин немесе құпиясөз",
        "users": "Қолданушылар", "database": "Дерекқор",
        "attacks_by_country": "Елдер бойынша шабуылдар", "requests": "Сұраныстар",
        "blocked": "Бұғатталған", "unblock": "Бұғатты алу",
        "high": "Жоғары", "medium": "Орташа", "low": "Төмен",
        "generate_report": "Есеп жасау", "export_pdf": "PDF экспорт",
        "daily_report": "Күнделікті", "weekly_report": "Апталық", "monthly_report": "Айлық",
        "online": "Онлайн", "offline": "Оффлайн", "active": "Белсенді",
        "notifications": "Хабарландырулар", "telegram_notifications": "Telegram",
        "email_notifications": "Email", "enabled": "Қосылған", "disabled": "Өшірілген",
        "drop_file": "Файлды сүйреңіз", "or": "немесе", "select_file": "Файлды таңдау",
        "analysis_result": "Талдау нәтижесі", "total_lines": "Жолдар",
        "attacks_found": "Шабуылдар", "unique_ips": "IP адрестер",
    }
}
# Темалар
DARK = {
    "bg1": "#0a0a0f", "bg2": "#12121a", "bg3": "#1a1a25",
    "purple": "#a855f7", "pink": "#ec4899", "blue": "#3b82f6", "cyan": "#06b6d4",
    "green": "#10b981", "red": "#ef4444", "yellow": "#f59e0b", "orange": "#f97316",
    "text1": "#ffffff", "text2": "#94a3b8", "text3": "#64748b", "border": "#2d2d3a",
    "input_bg": "#1e1e2e", "input_text": "#ffffff",
}
LIGHT = {
    "bg1": "#f8fafc", "bg2": "#ffffff", "bg3": "#ffffff",
    "purple": "#9333ea", "pink": "#db2777", "blue": "#2563eb", "cyan": "#0891b2",
    "green": "#059669", "red": "#dc2626", "yellow": "#d97706", "orange": "#ea580c",
    "text1": "#0f172a", "text2": "#475569", "text3": "#94a3b8", "border": "#e2e8f0",
    "input_bg": "#ffffff", "input_text": "#0f172a",
}

import random


# PostgreSQL
def safe_stats():
    if not DB_AVAILABLE:
        return (0, 0, 0)

    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM logs") # Все логи
        total_logs = cursor.fetchone()[0]

        # Атаки
        cursor.execute("""
            SELECT COUNT(*) FROM logs
            WHERE 
                -- SQL Injection
                (request_url ILIKE '%''%' OR request_url ILIKE '%select%' OR request_url ILIKE '%union%' 
                 OR request_url ILIKE '%or 1=1%' OR request_url ILIKE '%drop table%')
                OR
                -- XSS Attack
                (request_url ILIKE '%<script%' OR request_url ILIKE '%alert(%' OR request_url ILIKE '%onerror=%'
                 OR request_url ILIKE '%javascript:%')
                OR
                -- Path Traversal
                (request_url ILIKE '%../%' OR request_url ILIKE '%/etc/passwd%' OR request_url ILIKE '%..\\%')
                OR
                -- Command Injection
                (request_url ILIKE '%;ls%' OR request_url ILIKE '%|cat%' OR request_url ILIKE '%&whoami%'
                 OR request_url ILIKE '%;wget%' OR request_url ILIKE '%;curl%')
                OR
                -- Directory Scanning (404 с подозрительными путями)
                (status_code = 404 AND (request_url ILIKE '%.php%' OR request_url ILIKE '%.asp%' 
                 OR request_url ILIKE '%admin%' OR request_url ILIKE '%backup%' OR request_url ILIKE '%.env%'))
                OR
                -- Brute Force (401 на login/admin)
                (status_code = 401 AND (request_url ILIKE '%login%' OR request_url ILIKE '%admin%' 
                 OR request_url ILIKE '%auth%'))
                OR
                -- Unauthorized Access
                (status_code = 403)
        """)
        dangerous_logs = cursor.fetchone()[0] # Атаки

        # Заблок
        cursor.execute("SELECT COUNT(DISTINCT ip_address) FROM blacklist")
        blocked_ips = cursor.fetchone()[0]

        conn.close()
        return (total_logs, dangerous_logs, blocked_ips)
    except Exception as e:
        print(f"❌ Ошибка safe_stats: {e}")
        return (0, 0, 0)

def get_real_recent_attacks(limit=10):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT a.id, a.attack_type, a.ip_address, a.severity, a.detected_at
            FROM alerts a
            ORDER BY a.detected_at DESC
            LIMIT %s
        """, (limit,))
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        print(f" Ошибка получения атак: {e}")
        return []

# Топ атакующих IP
def safe_top_ips(n=5):
    if not DB_AVAILABLE:
        return []

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT ip_address, COUNT(*) as request_count
            FROM logs
            GROUP BY ip_address
            ORDER BY request_count DESC
            LIMIT %s
        """, (n,))
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        print(f" Ошибка safe_top_ips: {e}")
        return []

# код статусы
def safe_dist():

    if not DB_AVAILABLE:
        return []

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 
                CASE 
                    WHEN request_url ILIKE '%''%' OR request_url ILIKE '%select%' OR request_url ILIKE '%union%' THEN 'SQL Injection'
                    WHEN request_url ILIKE '%<script%' OR request_url ILIKE '%alert(%' THEN 'XSS Attack'
                    WHEN request_url ILIKE '%../%' OR request_url ILIKE '%/etc/passwd%' THEN 'Path Traversal'
                    WHEN request_url ILIKE '%;ls%' OR request_url ILIKE '%|cat%' THEN 'Command Injection'
                    WHEN status_code = 403 THEN 'Unauthorized Access'
                    WHEN status_code = 401 AND (request_url ILIKE '%login%' OR request_url ILIKE '%admin%') THEN 'Brute Force'
                    WHEN status_code = 404 AND (request_url ILIKE '%.php%' OR request_url ILIKE '%admin%') THEN 'Directory Scanning'
                    ELSE 'Other'
                END as attack_type,
                COUNT(*) as count
            FROM logs
            WHERE 
                (request_url ILIKE '%''%' OR request_url ILIKE '%select%' OR request_url ILIKE '%union%')
                OR (request_url ILIKE '%<script%' OR request_url ILIKE '%alert(%')
                OR (request_url ILIKE '%../%' OR request_url ILIKE '%/etc/passwd%')
                OR (request_url ILIKE '%;ls%' OR request_url ILIKE '%|cat%')
                OR status_code = 403
                OR (status_code = 401 AND (request_url ILIKE '%login%' OR request_url ILIKE '%admin%'))
                OR (status_code = 404 AND (request_url ILIKE '%.php%' OR request_url ILIKE '%admin%'))
            GROUP BY attack_type
            ORDER BY count DESC
        """)
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        print(f" Ошибка safe_dist: {e}")
        return []

# Все логи
def safe_logs():
    if not DB_AVAILABLE:
        return []

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, ip_address, request_url, status_code, log_timestamp
            FROM logs
            ORDER BY log_timestamp DESC
            LIMIT 100
        """)
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        print(f" Ошибка safe_logs: {e}")
        return []


def safe_alerts():
    if not DB_AVAILABLE:
        return []

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, ip_address, attack_type, severity, detected_at
            FROM alerts
            ORDER BY detected_at DESC
            LIMIT 100
        """)
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        print(f" Ошибка safe_alerts: {e}")
        return []

def safe_bl():
    """Чёрный список"""
    if not DB_AVAILABLE:
        return []

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT ip_address, reason, blocked_at
            FROM blacklist
            ORDER BY blocked_at DESC
        """)
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        print(f"Ошибка safe_bl: {e}")
        return []


def safe_login(u, p):
    """Авторизация пользователя"""
    if not DB_AVAILABLE:
        return False, None

    try:
        return login_user(u, p)
    except Exception as e:
        print(f"Ошибка safe_login: {e}")
        return False, None


def safe_register(u, p, e):
    if not DB_AVAILABLE:
        return False, "Database unavailable"

    try:
        return register_user(u, p, e)
    except Exception as ex:
        print(f"❌ Ошибка safe_register: {ex}")
        return False, str(ex)


# Анализатор логов
class LogAnalyzer:
    def __init__(self):
        # Регулярка
        self.pattern = re.compile(
            r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?"(?P<request>[^"]+)"\s+(?P<status>\d{3})'
        )
        self.detector = AttackDetector()

    def analyze(self, content):
        lines = content.split('\n')
        r = {"total": len(lines), "parsed": 0, "attacks": 0, "ips": set(), "types": defaultdict(int)}

        print(f"--- ЗАГРУЗКА В PostgreSQL ({len(lines)} строк) ---")

        if not DB_AVAILABLE:
            print(" PostgreSQL недоступна!")
            return r

        try:
            conn = get_connection()
            cursor = conn.cursor()

            for line in lines:
                if not line.strip():
                    continue

                m = self.pattern.search(line)
                if not m:
                    continue

                r["parsed"] += 1
                ip_val = m.group("ip")
                req_val = m.group("request")
                status_val = int(m.group("status"))
                r["ips"].add(ip_val)

                log_item = {
                    "request": req_val,
                    "status": status_val,
                    "user_agent": ""
                }

                # 1. Таблица логи
                cursor.execute("""
                    INSERT INTO logs (ip_address, request_url, status_code, user_agent, log_timestamp)
                    VALUES (%s, %s, %s, %s, NOW())
                    RETURNING id
                """, (ip_val, req_val, status_val, ""))

                log_id = cursor.fetchone()[0]

                # 2. Проверка на атаку
                threat = self.detector.check(log_item)

                if threat:
                    r["attacks"] += 1
                    r["types"][threat] += 1

                    # 3. таблица alerts
                    severity = "High" if any(word in threat for word in ["SQL", "Command", "XXE"]) else "Medium"

                    cursor.execute("""
                        INSERT INTO alerts (log_id, ip_address, attack_type, severity, detected_at)
                        VALUES (%s, %s, %s, %s, NOW())
                    """, (log_id, ip_val, threat, severity))

                    print(f" DETECT: {threat} | {ip_val}")

            conn.commit()
            conn.close()
            print(f"✅ Записано: {r['parsed']} логов, {r['attacks']} атак")

        except Exception as ex:
            print(f"❌ Ошибка записи в БД: {ex}")
            if conn:
                conn.rollback()

        r["ips"] = len(r["ips"])
        r["types"] = dict(r["types"])
        return r


# Главное
def main(page: ft.Page):
    page.title = "SAQSHY - LITE"
    page.padding = 0
    page.window.width = 1400
    page.window.height = 900

    state = {"theme": "dark", "lang": "ru", "logged": False, "user": None, "page": "dashboard", "tg": True, "em": True}
    analyzer = LogAnalyzer()
    search_index = {
        "ru": [
            {"name": "Главная", "desc": "Основная панель управления", "page": "dashboard", "icon": ft.Icons.DASHBOARD,
             "keywords": ["главная", "дашборд", "статистика", "обзор"]},
            {"name": "Черный список", "desc": "Управление заблокированными IP", "page": "blacklist",
             "icon": ft.Icons.BLOCK, "keywords": ["черный список", "блокировка", "ip", "ban"]},
            {"name": "Анализатор", "desc": "Загрузка и анализ логов", "page": "log_analyzer",
             "icon": ft.Icons.ANALYTICS, "keywords": ["анализатор", "логи", "загрузка", "файл", "парсер"]},
            {"name": "Отчеты", "desc": "Генерация PDF, Excel, Бэкап БД", "page": "reports", "icon": ft.Icons.ASSESSMENT,
             "keywords": ["отчеты", "pdf", "excel", "бэкап", "экспорт"]},
            {"name": "Настройки", "desc": "Тема, язык, уведомления", "page": "settings", "icon": ft.Icons.SETTINGS,
             "keywords": ["настройки", "тема", "язык", "telegram", "email", "темная", "светлая"]}
        ],
        "en": [
            {"name": "Dashboard", "desc": "Main control panel", "page": "dashboard", "icon": ft.Icons.DASHBOARD,
             "keywords": ["dashboard", "home", "statistics", "overview"]},
            {"name": "Blacklist", "desc": "Manage blocked IPs", "page": "blacklist", "icon": ft.Icons.BLOCK,
             "keywords": ["blacklist", "block", "ip", "ban"]},
            {"name": "Analyzer", "desc": "Upload and analyze logs", "page": "log_analyzer", "icon": ft.Icons.ANALYTICS,
             "keywords": ["analyzer", "logs", "upload", "file", "parser"]},
            {"name": "Reports", "desc": "Generate PDF, Excel, Database Backup", "page": "reports",
             "icon": ft.Icons.ASSESSMENT, "keywords": ["reports", "pdf", "excel", "backup", "export"]},
            {"name": "Settings", "desc": "Theme, language, notifications", "page": "settings",
             "icon": ft.Icons.SETTINGS,
             "keywords": ["settings", "theme", "language", "telegram", "email", "dark", "light"]},
        ],
        "kk": [
            {"name": "Басты бет", "desc": "Негізгі басқару панелі", "page": "dashboard", "icon": ft.Icons.DASHBOARD,
             "keywords": ["басты", "дашборд", "статистика", "шолу"]},
            {"name": "Қара тізім", "desc": "Бұғатталған IP басқару", "page": "blacklist", "icon": ft.Icons.BLOCK,
             "keywords": ["қара тізім", "блокировка", "ip", "бан"]},
            {"name": "Талдаушы", "desc": "Логтарды жүктеу және талдау", "page": "log_analyzer",
             "icon": ft.Icons.ANALYTICS, "keywords": ["талдаушы", "логтар", "жүктеу", "файл", "парсер"]},
            {"name": "Есептер", "desc": "PDF, Excel жасау, БД бэкап", "page": "reports", "icon": ft.Icons.ASSESSMENT,
             "keywords": ["есептер", "pdf", "excel", "бэкап", "экспорт"]},
            {"name": "Баптаулар", "desc": "Тақырып, тіл, хабарландырулар", "page": "settings",
             "icon": ft.Icons.SETTINGS,
             "keywords": ["баптаулар", "тақырып", "тіл", "telegram", "email", "қараңғы", "жарық"]},
        ]
    }

    def c():
        return DARK if state["theme"] == "dark" else LIGHT

    def t(k):
        return TRANSLATIONS.get(state["lang"], TRANSLATIONS["ru"]).get(k, k)

    def update_theme():
        page.bgcolor = c()["bg1"]
        page.update()

    def snack(msg, color=None):
        page.snack_bar = ft.SnackBar(ft.Text(msg, color=ft.Colors.WHITE), bgcolor=color or c()["purple"])
        page.snack_bar.open = True
        page.update()
# Навигация приложении
    def nav(p):
        state["previous_page"] = state.get("page", "dashboard")
        state["page"] = p
        if p == "dashboard":
            show_dashboard()
        elif p == "blacklist":
            show_blacklist()
        elif p == "reports":
            show_reports()
        elif p == "settings":
            show_settings()
        elif p == "admin":
            show_admin()
        elif p == "log_analyzer":
            show_analyzer()
# Sidebar
    def sidebar():
        colors = c()
        stats = safe_stats()

        def nav_btn(icon, label, pg, badge=None):
            active = state["page"] == pg
            items = [ft.Icon(icon, size=20, color=ft.Colors.WHITE if active else colors["text2"]),
                     ft.Text(label, size=14, color=ft.Colors.WHITE if active else colors["text2"], expand=True)]
            if badge and badge > 0:
                items.append(
                    ft.Container(ft.Text(str(badge) if badge < 999 else "999+", size=10, color=ft.Colors.WHITE),
                                 bgcolor=colors["red"], padding=ft.padding.symmetric(horizontal=8, vertical=2),
                                 border_radius=20))
            return ft.Container(ft.Row(items, spacing=14), padding=ft.padding.symmetric(horizontal=16, vertical=14),
                                border_radius=12, bgcolor=colors["purple"] if active else ft.Colors.TRANSPARENT,
                                gradient=ft.LinearGradient(
                                    colors=[colors["purple"], colors["pink"]]) if active else None,
                                on_click=lambda e: nav(pg), ink=True)

        def logout(e):
            state["logged"] = False
            state["user"] = None
            show_login()

        return ft.Container(
            ft.Column([
                ft.Container(ft.Row([
                    ft.Image(src="logotip.jpg", width=48, height=48, border_radius=12, fit=ft.ImageFit.COVER),
                    ft.Column([ft.Text(t("app_title"), size=20, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                               ft.Text(t("app_subtitle"), size=10, color=colors["text3"])], spacing=2)
                ], spacing=12), padding=16, margin=ft.margin.only(bottom=20),
                    bgcolor=ft.Colors.with_opacity(0.1, colors["purple"]), border_radius=16),
                ft.TextField(
                    prefix_icon=ft.Icons.SEARCH,
                    hint_text=t("search"),
                    border_radius=12,
                    bgcolor=colors["input_bg"],
                    height=48,
                    hint_style=ft.TextStyle(color=colors["text3"]),
                    text_style=ft.TextStyle(color=colors["input_text"]),
                    on_submit=perform_search  # ← ДОБАВЬ
                ),
                ft.Container(height=20),
                ft.Text(t("main"), size=11, color=colors["text3"], weight=ft.FontWeight.W_600),
                ft.Container(height=12),
                nav_btn(ft.Icons.DASHBOARD, t("dashboard"), "dashboard"),
                ft.Container(height=20),
                ft.Text(t("security"), size=11, color=colors["text3"], weight=ft.FontWeight.W_600),
                ft.Container(height=12),
                nav_btn(ft.Icons.BLOCK, t("blacklist"), "blacklist"),
                nav_btn(ft.Icons.ANALYTICS, t("log_analyzer"), "log_analyzer"),
                nav_btn(ft.Icons.ASSESSMENT, t("reports"), "reports"),
                ft.Container(height=20),
                ft.Text(t("system"), size=11, color=colors["text3"], weight=ft.FontWeight.W_600),
                ft.Container(height=12),
                nav_btn(ft.Icons.SETTINGS, t("settings"), "settings"),
                ft.Container(nav_btn(ft.Icons.ADMIN_PANEL_SETTINGS, t("admin_panel"), "admin"),
                             visible=state.get("user", {}).get("role") == "admin"),
                ft.Container(expand=True),
                ft.Container(ft.Row([
                    ft.Container(ft.Text(state["user"]["username"][0].upper() if state.get("user") else "U",
                                         size=16, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                                 width=44, height=44, border_radius=12,
                                 gradient=ft.LinearGradient(colors=[colors["pink"], colors["purple"]]),
                                 alignment=ft.alignment.center),
                    ft.Column([ft.Text(state["user"]["username"] if state.get("user") else "User",
                                       size=14, weight=ft.FontWeight.W_600, color=colors["text1"]),
                               ft.Text(state["user"]["role"] if state.get("user") else "user",
                                       size=12, color=colors["text3"])], spacing=2, expand=True),
                    ft.IconButton(ft.Icons.LOGOUT, icon_color=colors["red"], on_click=logout, tooltip=t("logout"))
                ], spacing=12), padding=16, bgcolor=colors["bg3"], border_radius=16)
            ], spacing=4, scroll=ft.ScrollMode.AUTO),
            width=280, bgcolor=colors["bg2"], padding=24,
            border=ft.border.only(right=ft.BorderSide(1, colors["border"])))
    def show_section_search_results(query, results):
        colors = c()
        state["page"] = "search_results"

        header = ft.Row([
            ft.IconButton(
                ft.Icons.ARROW_BACK,
                icon_color=colors["text1"],
                on_click=lambda e: nav(state.get("previous_page", "dashboard"))
            ),
            ft.Column([
                ft.Text(f'{t("search")}: {query}', size=28, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                ft.Text(f'{len(results)} {t("no_data") if not results else "разделов найдено"}', size=14,
                        color=colors["text2"])
            ], spacing=4)
        ], spacing=16)

        # Карточки разделов
        cards = []
        for item in results:
            card = ft.Container(
                ft.Row([
                    ft.Container(
                        ft.Icon(item["icon"], size=28, color=colors["purple"]),
                        width=60, height=60, border_radius=15,
                        bgcolor=ft.Colors.with_opacity(0.15, colors["purple"]),
                        alignment=ft.alignment.center
                    ),
                    ft.Column([
                        ft.Text(item["name"], size=18, weight=ft.FontWeight.W_600, color=colors["text1"]),
                        ft.Text(item["desc"], size=13, color=colors["text2"])
                    ], spacing=4, expand=True),
                    ft.Container(
                        ft.Icon(ft.Icons.ARROW_FORWARD, size=20, color=colors["text3"]),
                        width=40, height=40, border_radius=10,
                        bgcolor=colors["bg2"],
                        alignment=ft.alignment.center
                    )
                ], spacing=20),
                padding=24,
                bgcolor=colors["bg3"],
                border_radius=16,
                on_click=lambda e, page=item["page"]: nav(page),
                ink=True
            )
            cards.append(card)

        content = ft.Column(cards, spacing=16, scroll=ft.ScrollMode.AUTO)

        main = ft.Container(
            ft.Column([header, ft.Container(height=30), content]),
            padding=30,
            expand=True
        )

        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()

    def perform_search(e):
        query = e.control.value.strip().lower()
        if not query:
            return

        # Поиск в индексе разделов
        lang = state["lang"]
        results = []

        for item in search_index.get(lang, search_index["ru"]):
            # Поиск по названию, описанию и ключевым словам
            if (query in item["name"].lower() or
                    query in item["desc"].lower() or
                    any(query in keyword for keyword in item["keywords"])):
                results.append(item)

        if results:
            show_section_search_results(query, results)
        else:
            snack(f"❌ По запросу '{query}' ничего не найдено", c()["yellow"])

    SERVICE_START_TIME = datetime.now()

    def calculate_uptime():
        """Реальный uptime на основе PostgreSQL"""
        if not DB_AVAILABLE:
            runtime = datetime.now() - SERVICE_START_TIME
            hours = runtime.total_seconds() / 3600
            return f"{min(99.9, hours / 24 * 100):.1f}%"

        try:
            conn = get_connection()
            cursor = conn.cursor()

            # Количество серверных ошибок
            cursor.execute("SELECT COUNT(*) FROM logs WHERE status_code >= 500")
            errors = cursor.fetchone()[0]

            # Всего логов
            cursor.execute("SELECT COUNT(*) FROM logs")
            total = cursor.fetchone()[0]

            conn.close()

            if total == 0:
                return "100%"

            # Uptime = (успешные запросы / всего) × 100
            uptime = ((total - errors) / total) * 100
            return f"{uptime:.2f}%"

        except:
            return "N/A"

    def show_settings():
        colors = c()
        state["page"] = "settings"

        def change_theme(e):
            state["theme"] = "light" if state["theme"] == "dark" else "dark"
            update_theme()
            show_settings()

        # Обработчик смены языка
        def change_language(e):
            state["lang"] = e.control.value
            show_settings()

        # Заголовок
        header = ft.Row([
            ft.Row([
                ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"], on_click=lambda e: nav("dashboard")),
                ft.Text(t("settings"), size=28, weight=ft.FontWeight.BOLD, color=colors["text1"])
            ], spacing=16)
        ])

        # Карточка Темы
        theme_card = ft.Container(
            content=ft.Column([
                ft.Row([
                    ft.Icon(ft.Icons.BRIGHTNESS_6, color=colors["purple"], size=30),
                    ft.Text(t("theme"), size=18, weight=ft.FontWeight.W_600, color=colors["text1"])
                ]),
                ft.Container(height=10),
                ft.Switch(
                    label=t("dark_mode") if state["theme"] == "dark" else t("light_mode"),
                    value=state["theme"] == "dark",
                    active_color=colors["purple"],
                    on_change=change_theme
                )
            ]),
            bgcolor=colors["bg3"],
            padding=24,
            border_radius=20,
            margin=ft.margin.only(bottom=15)
        )

        # Карточка Языка
        lang_card = ft.Container(
            content=ft.Column([
                ft.Row([
                    ft.Icon(ft.Icons.LANGUAGE, color=colors["purple"], size=30),
                    ft.Text(t("language"), size=18, weight=ft.FontWeight.W_600, color=colors["text1"])
                ]),
                ft.Container(height=10),
                ft.RadioGroup(
                    content=ft.Column([
                        ft.Radio(value="ru", label="Русский", fill_color=colors["purple"]),
                        ft.Radio(value="en", label="English", fill_color=colors["purple"]),
                        ft.Radio(value="kk", label="Қазақша", fill_color=colors["purple"])
                    ]),
                    value=state["lang"],
                    on_change=change_language
                )
            ]),
            bgcolor=colors["bg3"],
            padding=24,
            border_radius=20
        )

        # Формируем контент
        content_column = ft.Column([
            header,
            ft.Container(height=20),
            theme_card,
            lang_card
        ], scroll=ft.ScrollMode.AUTO)

        main_content = ft.Container(content=content_column, padding=30, expand=True)

        page.clean()
        page.add(ft.Row([sidebar(), main_content], expand=True, spacing=0))
        update_theme()

    # === LOGIN ===
    def show_login():
        colors = c()
        user_f = ft.TextField(label=t("username"), prefix_icon=ft.Icons.PERSON_OUTLINE, border_radius=12,
                              width=350, height=56, bgcolor=colors["input_bg"], border_color=colors["border"],
                              text_style=ft.TextStyle(color=colors["input_text"]),
                              label_style=ft.TextStyle(color=colors["text3"]))
        pwd_f = ft.TextField(label=t("password"), prefix_icon=ft.Icons.LOCK_OUTLINE, password=True,
                             can_reveal_password=True, border_radius=12, width=350, height=56,
                             bgcolor=colors["input_bg"],
                             border_color=colors["border"], text_style=ft.TextStyle(color=colors["input_text"]),
                             label_style=ft.TextStyle(color=colors["text3"]))
        err = ft.Text("", color=colors["red"], size=14)

        def do_login(e):
            if not user_f.value or not pwd_f.value:
                err.value = f" {t('fill_all_fields')}"
                page.update()
                return
            ok, data = safe_login(user_f.value, pwd_f.value)
            if ok:
                state["logged"] = True
                state["user"] = data
                show_dashboard()
            else:
                err.value = f" {t('wrong_credentials')}"
                page.update()

        def change_lang(lang):
            def h(e):
                state["lang"] = lang
                show_login()

            return h

        lang_row = ft.Row([
            ft.Container(
                ft.Text("RU", size=12, color=ft.Colors.WHITE if state["lang"] == "ru" else colors["text3"]),
                padding=ft.padding.symmetric(horizontal=12, vertical=6), border_radius=8,
                bgcolor=colors["purple"] if state["lang"] == "ru" else colors["bg3"], on_click=change_lang("ru")),
            ft.Container(
                ft.Text("EN", size=12, color=ft.Colors.WHITE if state["lang"] == "en" else colors["text3"]),
                padding=ft.padding.symmetric(horizontal=12, vertical=6), border_radius=8,
                bgcolor=colors["purple"] if state["lang"] == "en" else colors["bg3"], on_click=change_lang("en")),
            ft.Container(
                ft.Text("KZ", size=12, color=ft.Colors.WHITE if state["lang"] == "kk" else colors["text3"]),
                padding=ft.padding.symmetric(horizontal=12, vertical=6), border_radius=8,
                bgcolor=colors["purple"] if state["lang"] == "kk" else colors["bg3"], on_click=change_lang("kk")),
        ], spacing=8, alignment=ft.MainAxisAlignment.CENTER)

        card = ft.Container(ft.Column([
            ft.Row([ft.Image(src="logotip.jpg", width=64, height=64, border_radius=18, fit=ft.ImageFit.COVER),
                    ft.Column([ft.Text(t("app_title"), size=32, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                               ft.Text(t("app_subtitle"), size=14, color=colors["text3"])], spacing=4)
                    ], spacing=20, alignment=ft.MainAxisAlignment.CENTER),
            ft.Container(height=40),
            ft.Text(t("welcome_back"), size=26, weight=ft.FontWeight.BOLD, color=colors["text1"]),
            ft.Text(t("enter_credentials"), size=15, color=colors["text2"]),
            ft.Container(height=30),
            user_f, ft.Container(height=16), pwd_f, ft.Container(height=10), err, ft.Container(height=24),
            ft.Container(ft.Text(t("login"), size=17, weight=ft.FontWeight.W_600, color=ft.Colors.WHITE),
                         width=350, height=54, border_radius=14,
                         gradient=ft.LinearGradient(colors=[colors["purple"], colors["pink"]]),
                         alignment=ft.alignment.center, on_click=do_login, ink=True),
            ft.Container(height=24),
            ft.Row([
                ft.Text(t("no_account"), size=14, color=colors["text2"]),
                ft.TextButton(
                    content=ft.Text(t("create_account"), size=14, color=colors["purple"]),
                    on_click=lambda e: show_register()
                )
            ], alignment=ft.MainAxisAlignment.CENTER),
            ft.Container(height=20),
            lang_row,
        ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),  # Конец Column
            padding=50,
            border_radius=28,
            bgcolor=colors["bg2"],
            shadow=ft.BoxShadow(
                spread_radius=1,
                blur_radius=30,
                color=ft.Colors.with_opacity(0.3, colors["purple"])
            )
        )  # Конец Container

        page.clean()
        page.add(ft.Container(card, expand=True, bgcolor=colors["bg1"], alignment=ft.alignment.center))
        update_theme()

    # === REGISTER ===
    def show_register():
        colors = c()
        user_f = ft.TextField(label=t("username"), width=350, height=56, bgcolor=colors["input_bg"],
                              text_style=ft.TextStyle(color=colors["input_text"]), border_radius=12)
        email_f = ft.TextField(label=t("email"), width=350, height=56, bgcolor=colors["input_bg"],
                               text_style=ft.TextStyle(color=colors["input_text"]), border_radius=12)
        pwd_f = ft.TextField(label=t("password"), password=True, width=350, height=56, bgcolor=colors["input_bg"],
                             text_style=ft.TextStyle(color=colors["input_text"]), border_radius=12)
        conf_f = ft.TextField(label=t("confirm_password"), password=True, width=350, height=56,
                              bgcolor=colors["input_bg"], text_style=ft.TextStyle(color=colors["input_text"]),
                              border_radius=12)
        msg = ft.Text("", size=14)

        def do_reg(e):
            if not all([user_f.value, email_f.value, pwd_f.value, conf_f.value]):
                msg.value, msg.color = f"❌ {t('fill_all_fields')}", colors["red"]
            elif pwd_f.value != conf_f.value:
                msg.value, msg.color = f"❌ {t('passwords_not_match')}", colors["red"]
            else:
                ok, m = safe_register(user_f.value, pwd_f.value, email_f.value)
                msg.value = f"✅ {t('registration_success')}" if ok else f"❌ {m}"
                msg.color = colors["green"] if ok else colors["red"]
            page.update()

        card = ft.Container(ft.Column([
            ft.Text(t("create_account"), size=26, weight=ft.FontWeight.BOLD, color=colors["text1"]),
            ft.Container(height=30),
            user_f, ft.Container(height=14), email_f, ft.Container(height=14),
            pwd_f, ft.Container(height=14), conf_f, ft.Container(height=10), msg, ft.Container(height=24),
            ft.Container(ft.Text(t("register"), size=17, color=ft.Colors.WHITE),
                         width=350, height=54, border_radius=14,
                         gradient=ft.LinearGradient(colors=[colors["purple"], colors["pink"]]),
                         alignment=ft.alignment.center, on_click=do_reg, ink=True),
            ft.Container(height=20),
            ft.Row([
                ft.Text(t("have_account"), size=14, color=colors["text2"]),
                ft.TextButton(
                    content=ft.Text(t("sign_in"), size=14, color=colors["purple"]),
                    on_click=lambda e: show_login()
                )
            ], alignment=ft.MainAxisAlignment.CENTER),
        ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),  # Закрыли Column
            padding=50,
            border_radius=28,
            bgcolor=colors["bg2"]
        )

        page.clean()
        page.add(ft.Container(card, expand=True, bgcolor=colors["bg1"], alignment=ft.alignment.center))
        update_theme()

    def show_dashboard():
        colors = c()
        state["page"] = "dashboard"
        stats = safe_stats()
        recent = get_real_recent_attacks(5)
        top_ips = safe_top_ips(5)
        dist = safe_dist()

        def stat_card(icon, label, value, color):
            return ft.Container(ft.Column([
                ft.Container(ft.Icon(icon, color=ft.Colors.WHITE, size=24), width=52, height=52, border_radius=14,
                             bgcolor=color),
                ft.Text(label, size=12, color=colors["text3"]),
                ft.Text(str(value), size=32, color=colors["text1"], weight=ft.FontWeight.BOLD),
            ], spacing=8, horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                padding=24, border_radius=20, bgcolor=colors["bg3"], expand=True)

        header = ft.Row([
            ft.Column([ft.Text(f"{t('welcome')}, {state['user']['username']}", size=32, weight=ft.FontWeight.BOLD,
                               color=colors["text1"]),
                       ft.Text(f"{t('system_status')}: {t('stable')}", size=16, color=colors["text2"])], spacing=8),
            ft.Row([ft.Container(ft.Row([ft.Container(width=8, height=8, border_radius=4, bgcolor=colors["green"]),
                                         ft.Text(t("live"), size=12, color=colors["green"])], spacing=8),
                                 padding=ft.padding.symmetric(horizontal=12, vertical=6), border_radius=20,
                                 bgcolor=ft.Colors.with_opacity(0.1, colors["green"])),
                    ft.Container(ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                                 padding=ft.padding.symmetric(horizontal=16, vertical=12), border_radius=12,
                                 bgcolor=colors["bg3"],
                                 on_click=lambda e: show_dashboard(), ink=True)], spacing=12)
        ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN)

        stats_row = ft.Row([
            stat_card(ft.Icons.SHIELD, t("total_attacks"), stats[1], colors["red"]),
            stat_card(ft.Icons.LOCK, t("blocked_ips"), stats[2], colors["orange"]),
            stat_card(ft.Icons.TIMER, t("uptime"), calculate_uptime(), colors["green"]),
            stat_card(ft.Icons.INSIGHTS, t("processed_logs"),
                      f"{stats[0] // 1000}K" if stats[0] >= 1000 else stats[0], colors["cyan"]),
        ], spacing=20)

        # Attack distribution
        chart_colors = [colors["purple"], colors["pink"], colors["cyan"], colors["yellow"], colors["green"]]
        total = sum(cnt for _, cnt in dist) if dist else 0
        chart_items = [
            ft.Row([ft.Container(width=12, height=12, border_radius=4, bgcolor=chart_colors[i % len(chart_colors)]),
                    ft.Text(atype, size=13, color=colors["text2"], expand=True),
                    ft.Text(f"{round(cnt / total * 100) if total > 0 else 0}%", size=13, weight=ft.FontWeight.W_600,
                            color=colors["text1"])
                    ], spacing=10) for i, (atype, cnt) in enumerate(dist[:5])]

        chart_card = ft.Container(ft.Column([
            ft.Text(t("attack_types"), size=18, weight=ft.FontWeight.BOLD, color=colors["text1"]),
            ft.Container(height=20),
            ft.Column(chart_items if chart_items else [ft.Text(t("no_data"), color=colors["text3"])], spacing=12)
        ]), padding=24, border_radius=20, bgcolor=colors["bg3"], expand=1)

        # Recent attacks
        def att_row(a):
            return ft.Container(ft.Row([
                ft.Text(f"#{a[0]}", size=12, color=colors["text3"], width=40),
                ft.Text(str(a[1]), size=14, weight=ft.FontWeight.W_600, color=colors["text1"], expand=True),
                ft.Text(str(a[2]), size=12, color=colors["cyan"], font_family="monospace", width=120),
                ft.Container(
                    ft.Text(str(a[3]), size=11, color=colors["red"] if a[3] == "High" else colors["yellow"]),
                    padding=ft.padding.symmetric(horizontal=10, vertical=4), border_radius=12,
                    bgcolor=ft.Colors.with_opacity(0.15, colors["red"] if a[3] == "High" else colors["yellow"]))
            ], spacing=12), padding=12, bgcolor=colors["bg2"], border_radius=10)

        attacks_card = ft.Container(ft.Column([
            ft.Row([ft.Text(t("recent_attacks"), size=18, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                    ft.Container(height=0)
                    ],
                   alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            ft.Container(height=16),
            ft.Column(
                [att_row(a) for a in recent] if recent else [ft.Text(t("no_attacks_found"), color=colors["text3"])],
                spacing=8)
        ]), padding=24, border_radius=20, bgcolor=colors["bg3"], expand=2)

        def ip_row(ip_data, rank):
            ip, cnt = ip_data
            rc = {1: colors["yellow"], 2: colors["text2"], 3: colors["orange"]}
            return ft.Container(ft.Row([
                ft.Container(ft.Text(str(rank), size=12, weight=ft.FontWeight.BOLD,
                                     color=colors["bg1"] if rank <= 3 else colors["text1"]),
                             width=28, height=28, border_radius=8, bgcolor=rc.get(rank, colors["bg3"]),
                             alignment=ft.alignment.center),
                ft.Text(str(ip), size=13, color=colors["text1"], font_family="monospace", expand=True),
                ft.Text(str(cnt), size=14, weight=ft.FontWeight.BOLD, color=colors["red"])
            ], spacing=12), padding=12, bgcolor=colors["bg2"], border_radius=10)

        top_card = ft.Container(ft.Column([
            ft.Text(t("top_attackers"), size=18, weight=ft.FontWeight.BOLD, color=colors["text1"]),
            ft.Container(height=16),
            ft.Column([ip_row(ip, i + 1) for i, ip in enumerate(top_ips[:5])] if top_ips else [
                ft.Text(t("no_data"), color=colors["text3"])], spacing=8)
        ]), padding=24, border_radius=20, bgcolor=colors["bg3"], expand=1)

        main = ft.Container(ft.Column([header, ft.Container(height=30), stats_row, ft.Container(height=20),
                                       ft.Row([chart_card, top_card], spacing=20), ft.Container(height=20),
                                       ft.Row([attacks_card], spacing=20)], scroll=ft.ScrollMode.AUTO), padding=30,
                            expand=True)

        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()



    # === LOGS ===
    def show_logs():
        colors = c()
        state["page"] = "logs"
        logs = safe_logs()

        def row(l):
            sc = colors["green"] if l[3] == 200 else colors["red"] if l[3] >= 400 else colors["yellow"]
            return ft.Container(ft.Row([
                ft.Text(str(l[0]), size=12, color=colors["text3"], width=50),
                ft.Text(l[1], size=13, color=colors["cyan"], font_family="monospace", width=130),
                ft.Text(str(l[2])[:60], size=12, color=colors["text2"], expand=True),
                ft.Container(ft.Text(str(l[3]), size=12, color=sc),
                             padding=ft.padding.symmetric(horizontal=10, vertical=4), border_radius=8,
                             bgcolor=ft.Colors.with_opacity(0.15, sc), width=60),
                ft.Text(str(l[4])[:16] if len(l) > 4 else "", size=11, color=colors["text3"], width=140)
            ], spacing=12), padding=16, border=ft.border.only(bottom=ft.BorderSide(1, colors["border"])))

        header = ft.Row([
            ft.Row([ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"],
                                  on_click=lambda e: nav("dashboard")),
                    ft.Column([ft.Text(t("all_logs"), size=28, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                               ft.Text(f"{len(logs)} {t('logs')}", size=14, color=colors["text2"])], spacing=4)],
                   spacing=16)
        ])

        tbl = ft.Container(ft.Column([
            ft.Container(ft.Row([ft.Text("ID", size=12, color=colors["text3"], width=50),
                                 ft.Text(t("ip_address"), size=12, color=colors["text3"], width=130),
                                 ft.Text(t("request"), size=12, color=colors["text3"], expand=True),
                                 ft.Text(t("status"), size=12, color=colors["text3"], width=60),
                                 ft.Text(t("timestamp"), size=12, color=colors["text3"], width=140)], spacing=12),
                         padding=ft.padding.symmetric(horizontal=16, vertical=12), bgcolor=colors["bg2"],
                         border_radius=12),
            ft.Column([row(l) for l in logs[:100]] if logs else [
                ft.Container(ft.Text(t("no_data"), color=colors["text3"]), padding=40)],
                      spacing=0, scroll=ft.ScrollMode.AUTO)
        ]), padding=24, border_radius=20, bgcolor=colors["bg3"])

        main = ft.Container(ft.Column([header, ft.Container(height=30), tbl]), padding=30, expand=True)
        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()

    def show_blacklist():
        colors = c()
        state["page"] = "blacklist"
        bl = safe_bl()

        def add_dlg(e):
            ip_f = ft.TextField(label=t("ip_address"), width=350)
            reason_f = ft.TextField(label=t("reason"), width=350)

            def add_ip(e):
                if not ip_f.value:
                    return

                # Добавление в PostgreSQL
                if DB_AVAILABLE:
                    try:
                        conn = get_connection()
                        cursor = conn.cursor()
                        cursor.execute("""
                            INSERT INTO blacklist (ip_address, reason, blocked_at)
                            VALUES (%s, %s, NOW())
                            ON CONFLICT (ip_address) DO NOTHING
                        """, (ip_f.value, reason_f.value or "Manual"))
                        conn.commit()
                        conn.close()

                        dlg.open = False
                        page.update()
                        snack(f"✅ IP {ip_f.value} {t('blocked')}", colors["green"])
                        show_blacklist()
                    except Exception as ex:
                        snack(f"❌ Ошибка: {ex}", colors["red"])
                else:
                    snack("❌ БД недоступна", colors["red"])

            def close(e):
                dlg.open = False
                page.update()

            dlg = ft.AlertDialog(
                title=ft.Text(t("add_to_blacklist")),
                content=ft.Column([ip_f, ft.Container(height=8), reason_f], tight=True),
                actions=[
                    ft.TextButton(t("cancel"), on_click=close),
                    ft.ElevatedButton(t("add"), bgcolor=colors["red"], color=ft.Colors.WHITE, on_click=add_ip)
                ]
            )
            page.overlay.append(dlg)
            dlg.open = True
            page.update()

        def remove(ip):
            def h(e):
                if DB_AVAILABLE:
                    try:
                        conn = get_connection()
                        cursor = conn.cursor()
                        cursor.execute("DELETE FROM blacklist WHERE ip_address = %s", (ip,))
                        conn.commit()
                        conn.close()
                        snack(f"✅ IP {ip} {t('unblock')}", colors["green"])
                        show_blacklist()
                    except Exception as ex:
                        snack(f"❌ Ошибка: {ex}", colors["red"])
                else:
                    snack("❌ БД недоступна", colors["red"])

            return h

        def row(item):
            return ft.Container(ft.Row(
                [ft.Container(ft.Icon(ft.Icons.BLOCK, size=20, color=colors["red"]), width=40, height=40,
                              border_radius=10, bgcolor=ft.Colors.with_opacity(0.1, colors["red"]),
                              alignment=ft.alignment.center), ft.Column(
                    [ft.Text(item[0], size=16, weight=ft.FontWeight.W_600, color=colors["text1"],
                             font_family="monospace"), ft.Text(item[1], size=13, color=colors["text2"])], spacing=4,
                    expand=True),
                 ft.Text(str(item[2])[:16] if len(item) > 2 else "", size=12, color=colors["text3"]),
                 ft.IconButton(ft.Icons.DELETE_OUTLINE, icon_color=colors["red"], tooltip=t("unblock"),
                               on_click=remove(item[0]))], spacing=16), padding=20, bgcolor=colors["bg3"],
                border_radius=16)

        header = ft.Row([ft.Row(
            [ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"], on_click=lambda e: nav("dashboard")),
             ft.Column([ft.Text(t("blacklist"), size=28, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                        ft.Text(f"{len(bl)} {t('blocked_ips')}", size=14, color=colors["text2"])], spacing=4)],
            spacing=16), ft.Container(ft.Row(
            [ft.Icon(ft.Icons.ADD, size=18, color=ft.Colors.WHITE), ft.Text(t("add"), color=ft.Colors.WHITE)],
            spacing=8), padding=ft.padding.symmetric(horizontal=16, vertical=12), border_radius=12,
            gradient=ft.LinearGradient(colors=[colors["red"], colors["pink"]]),
            on_click=add_dlg, ink=True)], alignment=ft.MainAxisAlignment.SPACE_BETWEEN)
        lst = ft.Column([row(item) for item in bl] if bl else [ft.Container(ft.Column(
            [ft.Icon(ft.Icons.BLOCK_OUTLINED, size=64, color=colors["text3"]), ft.Container(height=16),
             ft.Text(t("no_data"), size=18, weight=ft.FontWeight.BOLD, color=colors["text1"])],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER), padding=60)], spacing=12, scroll=ft.ScrollMode.AUTO)
        main = ft.Container(ft.Column([header, ft.Container(height=30), lst]), padding=30, expand=True)
        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()

    def show_reports():
        colors = c()
        state["page"] = "reports"
        status_text = ft.Text("", size=14, weight="w500")

        # --- 1. Логика PDF ---
        def generate_pdf(e):
            status_text.value = f"⏳ {t('generate_report')} PDF..."
            status_text.color = colors["purple"]
            page.update()
            try:
                stats = safe_stats()
                stats_dict = {"total_attacks": stats[1], "blocked": stats[2], "active": 0, "systems": stats[0]}
                filepath = report_generator.generate_pdf_report(stats_dict, get_real_recent_attacks(50), safe_top_ips(10))
                status_text.value = f"✅ PDF сохранен: {os.path.basename(filepath)}"
                status_text.color = colors["green"]
            except Exception as ex:
                status_text.value = f"❌ Ошибка PDF: {str(ex)}"
                status_text.color = colors["red"]
            page.update()

        # --- 2. Логика Excel ---
        def generate_excel(e):
            status_text.value = f"⏳ {t('generate_report')} Excel..."
            status_text.color = colors["purple"]
            page.update()
            try:
                filepath = report_generator.generate_excel_report(safe_logs(), safe_alerts())
                status_text.value = f"✅ Excel сохранен: {os.path.basename(filepath)}"
                status_text.color = colors["green"]
            except Exception as ex:
                status_text.value = f"❌ Ошибка Excel: {str(ex)}"
                status_text.color = colors["red"]
            page.update()

        # 3. Логика Бэкапа
        def create_backup_click(e):
            status_text.value = "⏳ Создание бэкапа..."
            status_text.color = colors["orange"]
            page.update()

            try:
                filepath = backup_manager.create_database_backup()

                if filepath:
                    status_text.value = f"✅ Бэкап БД создан: {os.path.basename(filepath)}"
                    status_text.color = colors["green"]
                else:
                    status_text.value = "❌ Бэкап отключен или произошла ошибка (см. консоль)"
                    status_text.color = colors["red"]
            except Exception as ex:
                status_text.value = f"❌ Критическая ошибка: {ex}"
                status_text.color = colors["red"]
            page.update()

        # Интерфейс
        header = ft.Row([
            ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"], on_click=lambda _: nav("dashboard")),
            ft.Text(t("reports"), size=28, weight="bold", color=colors["text1"])
        ], spacing=16)

        # карточки
        def action_card(icon, title, desc, btn_text, btn_color, on_click):
            return ft.Container(
                content=ft.Column([
                    ft.Icon(icon, size=40, color=btn_color),
                    ft.Text(title, size=18, weight="bold", color=colors["text1"]),
                    ft.Text(desc, size=12, color=colors["text2"], text_align="center"),
                    ft.Container(height=10),
                    ft.ElevatedButton(btn_text, on_click=on_click, bgcolor=btn_color, color="white")
                ], horizontal_alignment="center"),
                padding=24, bgcolor=colors["bg3"], border_radius=20, expand=True
            )

        cards_row = ft.Row([
            action_card(ft.Icons.PICTURE_AS_PDF, "PDF Report", "Статистика и графики",
                        t("generate_report"), colors["red"], generate_pdf),

            action_card(ft.Icons.TABLE_CHART, "Excel Data", "Логи и алерты",
                        t("generate_report"), colors["green"], generate_excel),

            action_card(ft.Icons.STORAGE, "Database Backup", "Полный дамп SQL",
                        t("create_backup") if "create_backup" in TRANSLATIONS["ru"] else "Создать бэкап",
                        colors["orange"], create_backup_click)
        ], spacing=20)

        page.clean()
        page.add(ft.Row([
            sidebar(),
            ft.Container(
                content=ft.Column([
                    header,
                    ft.Container(height=20),
                    cards_row,
                    ft.Container(height=20),
                    status_text
                ]),
                padding=30, expand=True
            )
        ], expand=True))
        update_theme()

    def show_settings():
        colors = c()
        state["page"] = "settings"

        def toggle_theme(e):
            state["theme"] = "light" if state["theme"] == "dark" else "dark"
            show_settings()

        def change_lang(lang):
            def h(e):
                state["lang"] = lang
                show_settings()

            return h

        def toggle_tg(e):
            state["tg"] = not state["tg"]
            snack(f"Telegram: {t('enabled') if state['tg'] else t('disabled')}")

        def toggle_email(e):
            state["em"] = not state["em"]
            snack(f"Email: {t('enabled') if state['em'] else t('disabled')}")

        header = ft.Row([ft.Row(
            [ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"], on_click=lambda e: nav("dashboard")),
             ft.Text(t("settings"), size=28, weight=ft.FontWeight.BOLD, color=colors["text1"])], spacing=16)])
        theme_sec = ft.Container(ft.Column([ft.Row([ft.Icon(ft.Icons.BRIGHTNESS_6, color=colors["purple"]),
                                                    ft.Text(t("theme"), size=18, weight=ft.FontWeight.W_600,
                                                            color=colors["text1"])], spacing=12),
                                            ft.Container(height=16), ft.Row(
                [ft.Text(t("light_mode"), size=14, color=colors["text2"]),
                 ft.Switch(value=state["theme"] == "dark", active_color=colors["purple"], on_change=toggle_theme),
                 ft.Text(t("dark_mode"), size=14, color=colors["text2"])], spacing=16)]), padding=24,
                                 border_radius=20, bgcolor=colors["bg3"])
        lang_sec = ft.Container(ft.Column([ft.Row([ft.Icon(ft.Icons.LANGUAGE, color=colors["purple"]),
                                                   ft.Text(t("language"), size=18, weight=ft.FontWeight.W_600,
                                                           color=colors["text1"])], spacing=12),
                                           ft.Container(height=16), ft.Row([ft.Container(
                ft.Text("Русский", size=14, color=ft.Colors.WHITE if state["lang"] == "ru" else colors["text2"]),
                padding=ft.padding.symmetric(horizontal=24, vertical=12), border_radius=12,
                bgcolor=colors["purple"] if state["lang"] == "ru" else colors["bg2"], on_click=change_lang("ru"),
                ink=True), ft.Container(
                ft.Text("English", size=14, color=ft.Colors.WHITE if state["lang"] == "en" else colors["text2"]),
                padding=ft.padding.symmetric(horizontal=24, vertical=12), border_radius=12,
                bgcolor=colors["purple"] if state["lang"] == "en" else colors["bg2"], on_click=change_lang("en"),
                ink=True), ft.Container(
                ft.Text("Қазақша", size=14, color=ft.Colors.WHITE if state["lang"] == "kk" else colors["text2"]),
                padding=ft.padding.symmetric(horizontal=24, vertical=12), border_radius=12,
                bgcolor=colors["purple"] if state["lang"] == "kk" else colors["bg2"], on_click=change_lang("kk"),
                ink=True)], spacing=12)]), padding=24, border_radius=20, bgcolor=colors["bg3"])
        notif_sec = ft.Container(ft.Column([ft.Row([ft.Icon(ft.Icons.NOTIFICATIONS, color=colors["purple"]),
                                                    ft.Text(t("notifications"), size=18, weight=ft.FontWeight.W_600,
                                                            color=colors["text1"])], spacing=12),
                                            ft.Container(height=16), ft.Row(
                [ft.Icon(ft.Icons.TELEGRAM, size=20, color=colors["cyan"]),
                 ft.Text(t("telegram_notifications"), size=14, color=colors["text2"], expand=True),
                 ft.Switch(value=state["tg"], active_color=colors["green"], on_change=toggle_tg)], spacing=12),
                                            ft.Container(height=8), ft.Row(
                [ft.Icon(ft.Icons.EMAIL, size=20, color=colors["pink"]),
                 ft.Text(t("email_notifications"), size=14, color=colors["text2"], expand=True),
                 ft.Switch(value=state["em"], active_color=colors["green"], on_change=toggle_email)], spacing=12)]),
                                 padding=24, border_radius=20, bgcolor=colors["bg3"])
        main = ft.Container(ft.Column(
            [header, ft.Container(height=30), theme_sec, ft.Container(height=16), lang_sec, ft.Container(height=16),
             notif_sec], scroll=ft.ScrollMode.AUTO), padding=30, expand=True)
        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()

    def show_admin():
        colors = c()
        state["page"] = "admin"
        db_status = "Offline"
        db_color = colors["red"]
        if DB_AVAILABLE:
            try:
                conn = get_connection()
                if conn:
                    db_status = "Online"
                    db_color = colors["green"]
                    conn.close()
            except:
                pass

        def status_card(title, status, color, icon):
            return ft.Container(ft.Column(
                [ft.Container(ft.Icon(icon, size=32, color=color), width=64, height=64, border_radius=16,
                              bgcolor=ft.Colors.with_opacity(0.1, color), alignment=ft.alignment.center),
                 ft.Container(height=12), ft.Text(title, size=14, color=colors["text2"]), ft.Row(
                    [ft.Container(width=10, height=10, border_radius=5, bgcolor=color),
                     ft.Text(status, size=16, weight=ft.FontWeight.W_600, color=color)], spacing=8,
                    alignment=ft.MainAxisAlignment.CENTER)], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                padding=24, bgcolor=colors["bg3"], border_radius=16, expand=True)

        users = []
        if DB_AVAILABLE:
            try:
                conn = get_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT username, email, role FROM users LIMIT 10")
                results = cursor.fetchall()
                users = [{"name": r[0], "email": r[1], "role": r[2]} for r in results]
                conn.close()
            except:
                pass

        def user_row(u):
            rc = colors["purple"] if u["role"] == "admin" else colors["blue"]
            return ft.Container(ft.Row([ft.Container(
                ft.Text(u["name"][0].upper(), size=14, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                width=40, height=40, border_radius=10, bgcolor=rc, alignment=ft.alignment.center), ft.Column(
                [ft.Text(u["name"], size=14, weight=ft.FontWeight.W_600, color=colors["text1"]),
                 ft.Text(u["email"], size=12, color=colors["text2"])], spacing=2, expand=True), ft.Container(
                ft.Text(u["role"], size=12, color=rc, weight=ft.FontWeight.W_600),
                padding=ft.padding.symmetric(horizontal=12, vertical=6), border_radius=20,
                bgcolor=ft.Colors.with_opacity(0.1, rc))], spacing=14), padding=16, bgcolor=colors["bg2"],
                border_radius=12)

        header = ft.Row([ft.Row([ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"],
                                               on_click=lambda e: nav("dashboard")), ft.Column(
            [ft.Text(t("admin_panel"), size=28, weight=ft.FontWeight.BOLD, color=colors["text1"]),
             ft.Text(t("system_status"), size=14, color=colors["text2"])], spacing=4)], spacing=16),
                         ft.Container(
                             ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                             padding=ft.padding.symmetric(horizontal=16, vertical=12), border_radius=12,
                             bgcolor=colors["bg3"], on_click=lambda e: show_admin(), ink=True)],
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN)
        status_row = ft.Row([status_card(t("database"), db_status, db_color, ft.Icons.STORAGE),
                             status_card("Parser", t("active"), colors["green"], ft.Icons.ANALYTICS),
                             status_card("API", t("online"), colors["green"], ft.Icons.API),
                             status_card(t("system"), t("stable"), colors["green"], ft.Icons.COMPUTER)],
                            spacing=20)
        users_sec = ft.Container(ft.Column(
            [ft.Text(t("users"), size=20, weight=ft.FontWeight.BOLD, color=colors["text1"]),
             ft.Container(height=16), ft.Column([user_row(u) for u in users], spacing=10)]), padding=24,
            border_radius=20, bgcolor=colors["bg3"])
        main = ft.Container(
            ft.Column([header, ft.Container(height=30), status_row, ft.Container(height=20), users_sec],
                      scroll=ft.ScrollMode.AUTO), padding=30, expand=True)
        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()

    def show_analyzer():
        colors = c()
        state["page"] = "log_analyzer"
        result_ref = ft.Ref[ft.Container]()

        def on_pick(e: ft.FilePickerResultEvent):
            if e.files:
                try:
                    with open(e.files[0].path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()

                    r = analyzer.analyze(content)
                    show_result(r)

                    snack(f" Загружено! Найдено атак: {r['attacks']}. Обновите дашборд кнопкой 'Главная'",
                          colors["green"])

                except Exception as ex:
                    snack(f" Ошибка файла: {ex}", colors["red"])

        def show_result(r):
            items = [ft.Row([ft.Container(width=12, height=12, border_radius=4, bgcolor=colors["purple"]),
                             ft.Text(atype, size=14, color=colors["text2"], expand=True),
                             ft.Text(str(cnt), size=14, weight=ft.FontWeight.BOLD, color=colors["text1"])],
                            spacing=10) for atype, cnt in r["types"].items()]
            result_ref.current.content = ft.Column(
                [ft.Text(t("analysis_result"), size=22, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                 ft.Container(height=20), ft.Row([ft.Container(ft.Column(
                    [ft.Text(t("total_lines"), size=12, color=colors["text3"]),
                     ft.Text(str(r["total"]), size=32, weight=ft.FontWeight.BOLD, color=colors["text1"])],
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER), padding=24, border_radius=16,
                    bgcolor=colors["bg3"], expand=True),
                    ft.Container(ft.Column([ft.Text(t("attacks_found"), size=12,
                                                    color=colors["text3"]),
                                            ft.Text(str(r["attacks"]), size=32,
                                                    weight=ft.FontWeight.BOLD,
                                                    color=colors["red"])],
                                           horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                                 padding=24, border_radius=16,
                                 bgcolor=colors["bg3"], expand=True),
                    ft.Container(ft.Column(
                        [ft.Text(t("unique_ips"), size=12, color=colors["text3"]),
                         ft.Text(str(r["ips"]), size=32,
                                 weight=ft.FontWeight.BOLD,
                                 color=colors["cyan"])],
                        horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                        padding=24, border_radius=16,
                        bgcolor=colors["bg3"], expand=True)],
                    spacing=20), ft.Container(height=20), ft.Container(ft.Column(
                    [ft.Text(t("attack_types"), size=18, weight=ft.FontWeight.BOLD, color=colors["text1"]),
                     ft.Container(height=16), ft.Column(items if items else [
                        ft.Text(f"✅ {t('no_attacks_found')}", size=14, color=colors["green"])], spacing=12)]),
                    padding=24,
                    border_radius=16,
                    bgcolor=
                    colors[
                        "bg3"])])
            result_ref.current.visible = True
            page.update()

        picker = ft.FilePicker(on_result=on_pick)
        page.overlay.append(picker)

        def pick(e):
            picker.pick_files(allowed_extensions=["log", "txt"])

        header = ft.Row([ft.Row([ft.IconButton(ft.Icons.ARROW_BACK, icon_color=colors["text1"],
                                               on_click=lambda e: nav("dashboard")),
                                 ft.Text(t("log_analyzer"), size=28, weight=ft.FontWeight.BOLD,
                                         color=colors["text1"])], spacing=16)])
        upload = ft.Container(ft.Column(
            [ft.Icon(ft.Icons.CLOUD_UPLOAD, size=64, color=colors["purple"]), ft.Container(height=16),
             ft.Text(t("drop_file"), size=18, color=colors["text1"], weight=ft.FontWeight.W_500),
             ft.Text(t("or"), size=14, color=colors["text3"]), ft.Container(height=16),
             ft.Container(ft.Text(t("select_file"), size=14, color=ft.Colors.WHITE, weight=ft.FontWeight.W_600),
                          padding=ft.padding.symmetric(horizontal=24, vertical=12), border_radius=12,
                          gradient=ft.LinearGradient(colors=[colors["purple"], colors["pink"]]), on_click=pick,
                          ink=True)], horizontal_alignment=ft.CrossAxisAlignment.CENTER), padding=60,
            border_radius=20, bgcolor=colors["bg3"],
            border=ft.border.all(2, ft.Colors.with_opacity(0.3, colors["purple"])),
            on_click=pick, ink=True)
        main = ft.Container(ft.Column([header, ft.Container(height=30), upload, ft.Container(height=30),
                                       ft.Container(ref=result_ref, visible=False)], scroll=ft.ScrollMode.AUTO),
                            padding=30, expand=True)
        page.clean()
        page.add(ft.Row([sidebar(), main], expand=True, spacing=0))
        update_theme()

    show_login()


if __name__ == "__main__":
    ft.app(target=main)
