import flet as ft
import os
import sys
from datetime import datetime
import json

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.append(parent_dir)

from database.db import get_connection, login_user, register_user
from database.queries import (
    get_stats,
    get_recent_attacks,
    get_top_attacking_ips,
    get_attack_types_distribution,
    get_all_logs,
    get_all_alerts,
    get_blacklist,
    insert_to_blacklist,
    remove_from_blacklist,
)

# ==================== TRANSLATIONS ====================
TRANSLATIONS = {
    "ru": {
        "app_title": "SAQSHY", "app_subtitle": "Система безопасности",
        "login": "Войти", "register": "Регистрация",
        "username": "Имя пользователя", "password": "Пароль", "email": "Email",
        "confirm_password": "Подтвердите пароль",
        "welcome": "Добро пожаловать", "welcome_back": "С возвращением",
        "dashboard": "Главная", "attacks": "Атаки", "logs": "Логи",
        "geo_map": "Geo карта", "blacklist": "Чёрный список",
        "alerts": "Уведомления", "reports": "Отчёты",
        "settings": "Настройки", "admin_panel": "Админ панель",
        "log_analyzer": "Анализатор логов", "profile": "Профиль",
        "logout": "Выйти", "search": "Поиск...",
        "total_attacks": "Всего атак", "blocked_ips": "Заблокировано IP",
        "uptime": "Время работы", "processed_logs": "Обработано логов",
        "attack_types": "Типы атак", "recent_attacks": "Последние атаки",
        "top_attackers": "Топ атакующих", "view_all": "Смотреть все",
        "type": "Тип", "ip_address": "IP адрес", "severity": "Уровень",
        "status": "Статус", "time": "Время", "country": "Страна",
        "refresh": "Обновить", "back": "Назад",
        "no_data": "Нет данных", "no_attacks_found": "Атаки не найдены",
        "add": "Добавить", "remove": "Удалить", "cancel": "Отмена",
        "reason": "Причина", "add_to_blacklist": "Добавить в чёрный список",
        "success": "Успешно", "error": "Ошибка",
        "all_logs": "Все логи", "all_alerts": "Все уведомления",
        "request": "Запрос", "timestamp": "Время",
        "live": "LIVE", "stable": "Стабильно", "system_status": "Статус системы",
        "dark_mode": "Тёмный режим", "light_mode": "Светлый режим",
        "language": "Язык", "theme": "Тема",
        "main": "ОСНОВНОЕ", "security": "БЕЗОПАСНОСТЬ", "system": "СИСТЕМА",
        "coming_soon": "Скоро будет", "feature_not_available": "Функция в разработке",
        "no_account": "Нет аккаунта?", "have_account": "Уже есть аккаунт?",
        "create_account": "Создать аккаунт", "sign_in": "Войти",
        "enter_credentials": "Введите ваши данные для входа",
        "fill_all_fields": "Заполните все поля",
        "passwords_not_match": "Пароли не совпадают",
        "username_taken": "Это имя пользователя занято",
        "registration_success": "Регистрация успешна! Можете войти",
        "wrong_credentials": "Неверный логин или пароль",
        "users": "Пользователи", "database": "База данных",
        "parser_status": "Статус парсера", "api_status": "Статус API",
        "active": "Активен", "inactive": "Неактивен", "online": "Онлайн", "offline": "Оффлайн",
        "attack_map": "Карта атак", "attacks_by_country": "Атаки по странам",
        "total": "Всего", "today": "Сегодня", "this_week": "За неделю", "this_month": "За месяц",
        "generate_report": "Создать отчёт", "export_pdf": "Экспорт PDF", "export_excel": "Экспорт Excel",
        "report_type": "Тип отчёта", "daily_report": "Дневной отчёт", "weekly_report": "Недельный отчёт",
        "monthly_report": "Месячный отчёт", "custom_report": "Пользовательский отчёт",
        "date_from": "Дата от", "date_to": "Дата до",
        "block": "Заблокировать", "unblock": "Разблокировать",
        "blocked_at": "Заблокирован", "blocked_by": "Кем заблокирован",
        "high": "Высокий", "medium": "Средний", "low": "Низкий",
        "critical": "Критический", "warning": "Предупреждение", "info": "Информация",
        "sql_injection": "SQL Injection", "xss_attack": "XSS Attack",
        "path_traversal": "Path Traversal", "ddos": "DDoS", "brute_force": "Brute Force",
        "requests": "Запросов", "unique_ips": "Уникальных IP",
        "role": "Роль", "created_at": "Создан", "last_login": "Последний вход",
        "admin": "Администратор", "user": "Пользователь",
    },
    "en": {
        "app_title": "SAQSHY", "app_subtitle": "Security System",
        "login": "Login", "register": "Register",
        "username": "Username", "password": "Password", "email": "Email",
        "confirm_password": "Confirm Password",
        "welcome": "Welcome", "welcome_back": "Welcome back",
        "dashboard": "Dashboard", "attacks": "Attacks", "logs": "Logs",
        "geo_map": "Geo Map", "blacklist": "Blacklist",
        "alerts": "Alerts", "reports": "Reports",
        "settings": "Settings", "admin_panel": "Admin Panel",
        "log_analyzer": "Log Analyzer", "profile": "Profile",
        "logout": "Logout", "search": "Search...",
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
        "success": "Success", "error": "Error",
        "all_logs": "All Logs", "all_alerts": "All Alerts",
        "request": "Request", "timestamp": "Timestamp",
        "live": "LIVE", "stable": "Stable", "system_status": "System Status",
        "dark_mode": "Dark Mode", "light_mode": "Light Mode",
        "language": "Language", "theme": "Theme",
        "main": "MAIN", "security": "SECURITY", "system": "SYSTEM",
        "coming_soon": "Coming Soon", "feature_not_available": "Feature under development",
        "no_account": "Don't have an account?", "have_account": "Already have an account?",
        "create_account": "Create Account", "sign_in": "Sign In",
        "enter_credentials": "Enter your credentials to login",
        "fill_all_fields": "Fill all fields",
        "passwords_not_match": "Passwords don't match",
        "username_taken": "This username is taken",
        "registration_success": "Registration successful! You can login",
        "wrong_credentials": "Wrong username or password",
        "users": "Users", "database": "Database",
        "parser_status": "Parser Status", "api_status": "API Status",
        "active": "Active", "inactive": "Inactive", "online": "Online", "offline": "Offline",
        "attack_map": "Attack Map", "attacks_by_country": "Attacks by Country",
        "total": "Total", "today": "Today", "this_week": "This Week", "this_month": "This Month",
        "generate_report": "Generate Report", "export_pdf": "Export PDF", "export_excel": "Export Excel",
        "report_type": "Report Type", "daily_report": "Daily Report", "weekly_report": "Weekly Report",
        "monthly_report": "Monthly Report", "custom_report": "Custom Report",
        "date_from": "Date From", "date_to": "Date To",
        "block": "Block", "unblock": "Unblock",
        "blocked_at": "Blocked At", "blocked_by": "Blocked By",
        "high": "High", "medium": "Medium", "low": "Low",
        "critical": "Critical", "warning": "Warning", "info": "Info",
        "sql_injection": "SQL Injection", "xss_attack": "XSS Attack",
        "path_traversal": "Path Traversal", "ddos": "DDoS", "brute_force": "Brute Force",
        "requests": "Requests", "unique_ips": "Unique IPs",
        "role": "Role", "created_at": "Created", "last_login": "Last Login",
        "admin": "Administrator", "user": "User",
    }
}

DARK_THEME = {
    "bg_primary": "#0a0a0f", "bg_secondary": "#12121a", "bg_card": "#1a1a25",
    "accent_purple": "#a855f7", "accent_pink": "#ec4899", "accent_blue": "#3b82f6",
    "accent_cyan": "#06b6d4", "accent_green": "#10b981", "accent_red": "#ef4444",
    "accent_yellow": "#f59e0b", "text_primary": "#ffffff", "text_secondary": "#94a3b8",
    "text_muted": "#64748b", "border_color": "#2d2d3a",
}

LIGHT_THEME = {
    "bg_primary": "#f8fafc", "bg_secondary": "#ffffff", "bg_card": "#ffffff",
    "accent_purple": "#9333ea", "accent_pink": "#db2777", "accent_blue": "#2563eb",
    "accent_cyan": "#0891b2", "accent_green": "#059669", "accent_red": "#dc2626",
    "accent_yellow": "#d97706", "text_primary": "#0f172a", "text_secondary": "#475569",
    "text_muted": "#94a3b8", "border_color": "#e2e8f0",
}


def main(page: ft.Page):
    page.title = "SAQSHY - Security Dashboard"
    page.padding = 0
    page.spacing = 0
    page.window.width = 1400
    page.window.height = 900

    app_state = {
        "theme": "dark",
        "language": "ru",
        "logged_in": False,
        "user": None,
        "current_page": "dashboard",
        "search_query": ""
    }

    def get_colors():
        return DARK_THEME if app_state["theme"] == "dark" else LIGHT_THEME

    def t(key):
        lang = app_state["language"]
        return TRANSLATIONS.get(lang, TRANSLATIONS["en"]).get(key, key)

    def update_theme():
        colors = get_colors()
        page.bgcolor = colors["bg_primary"]
        page.update()

    def show_snackbar(message, color=None):
        colors = get_colors()
        page.snack_bar = ft.SnackBar(
            content=ft.Text(message, color=ft.Colors.WHITE),
            bgcolor=color or colors["accent_purple"],
        )
        page.snack_bar.open = True
        page.update()

    def create_stat_card(icon, label, value, change):
        colors = get_colors()
        return ft.Container(
            content=ft.Column([
                ft.Container(
                    content=ft.Icon(icon, color=ft.Colors.WHITE, size=24),
                    width=52, height=52, border_radius=14,
                    gradient=ft.LinearGradient(colors=[colors["accent_purple"], colors["accent_pink"]]),
                ),
                ft.Text(label, size=12, color=colors["text_muted"]),
                ft.Text(str(value), size=32, color=colors["text_primary"], weight=ft.FontWeight.BOLD),
                ft.Text(change, size=12, color=colors["accent_green"]),
            ], spacing=8),
            padding=24, border_radius=20, bgcolor=colors["bg_card"],
            border=ft.border.all(1, colors["border_color"]), expand=True,
        )

    # ==================== НАВИГАЦИЯ ====================

    def navigate_to(page_name):
        """ГЛАВНАЯ функция навигации"""
        print(f"🔄 Навигация на: {page_name}")
        app_state["current_page"] = page_name

        if page_name == "dashboard":
            show_dashboard()
        elif page_name == "attacks":
            show_attacks_page()
        elif page_name == "logs":
            show_logs_page()
        elif page_name == "blacklist":
            show_blacklist_page()
        elif page_name == "geo_map":
            show_geo_map_page()
        elif page_name == "alerts":
            show_alerts_page()
        elif page_name == "reports":
            show_reports_page()
        elif page_name == "log_analyzer":
            show_coming_soon("log_analyzer")
        elif page_name == "settings":
            show_settings()
        elif page_name == "admin":
            show_admin_panel()

    def create_nav_button(icon, label, page_name, badge=None):
        colors = get_colors()
        is_active = app_state["current_page"] == page_name

        def handle_click(e):
            navigate_to(page_name)

        items = [
            ft.Icon(icon, size=20, color=ft.Colors.WHITE if is_active else colors["text_secondary"]),
            ft.Text(label, size=14, color=ft.Colors.WHITE if is_active else colors["text_secondary"])
        ]

        if badge:
            items.append(ft.Container(
                content=ft.Text(str(badge), size=11, color=ft.Colors.WHITE, weight=ft.FontWeight.BOLD),
                bgcolor=colors["accent_red"],
                padding=ft.padding.symmetric(horizontal=8, vertical=2),
                border_radius=20,
            ))

        return ft.Container(
            content=ft.Row(items, spacing=14),
            padding=ft.padding.symmetric(horizontal=16, vertical=14),
            border_radius=12,
            bgcolor=colors["accent_purple"] if is_active else ft.Colors.TRANSPARENT,
            on_click=handle_click,
            ink=True,
        )

    def create_sidebar():
        colors = get_colors()
        stats = get_stats()

        def on_search_change(e):
            app_state["search_query"] = e.control.value

        search_field = ft.TextField(
            prefix_icon=ft.Icons.SEARCH,
            hint_text=t("search"),
            border_radius=12,
            bgcolor=colors["bg_card"],
            height=48,
            on_change=on_search_change,
        )

        def handle_logout(e):
            app_state["logged_in"] = False
            app_state["user"] = None
            show_login()

        return ft.Container(
            content=ft.Column([
                # Лого
                ft.Container(
                    content=ft.Row([
                        ft.Container(
                            content=ft.Text("S", size=20, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                            width=48, height=48, border_radius=12,
                            gradient=ft.LinearGradient(colors=[colors["accent_purple"], colors["accent_pink"]]),
                            alignment=ft.alignment.center,
                        ),
                        ft.Column([
                            ft.Text(t("app_title"), size=20, weight=ft.FontWeight.BOLD, color=colors["text_primary"]),
                            ft.Text(t("app_subtitle"), size=10, color=colors["text_muted"]),
                        ], spacing=2)
                    ], spacing=12),
                    padding=16, margin=ft.margin.only(bottom=20),
                    bgcolor=ft.Colors.with_opacity(0.1, colors["accent_purple"]),
                    border_radius=16,
                ),

                search_field,
                ft.Container(height=20),

                # ОСНОВНОЕ
                ft.Text(t("main"), size=11, color=colors["text_muted"], weight=ft.FontWeight.W_600),
                ft.Container(height=12),
                create_nav_button(ft.Icons.DASHBOARD, t("dashboard"), "dashboard"),
                create_nav_button(ft.Icons.SHIELD, t("attacks"), "attacks", badge=stats[1] if stats[1] > 0 else None),
                create_nav_button(ft.Icons.DESCRIPTION, t("logs"), "logs"),
                create_nav_button(ft.Icons.PUBLIC, t("geo_map"), "geo_map"),

                ft.Container(height=20),

                # БЕЗОПАСНОСТЬ
                ft.Text(t("security"), size=11, color=colors["text_muted"], weight=ft.FontWeight.W_600),
                ft.Container(height=12),
                create_nav_button(ft.Icons.BLOCK, t("blacklist"), "blacklist"),
                create_nav_button(ft.Icons.WARNING, t("alerts"), "alerts"),
                create_nav_button(ft.Icons.ASSESSMENT, t("reports"), "reports"),

                ft.Container(height=20),

                # СИСТЕМА
                ft.Text(t("system"), size=11, color=colors["text_muted"], weight=ft.FontWeight.W_600),
                ft.Container(height=12),
                create_nav_button(ft.Icons.ANALYTICS, t("log_analyzer"), "log_analyzer"),
                create_nav_button(ft.Icons.SETTINGS, t("settings"), "settings"),
                create_nav_button(ft.Icons.ADMIN_PANEL_SETTINGS, t("admin_panel"), "admin") if app_state.get("user") and
                                                                                               app_state["user"].get(
                                                                                                   "role") == "admin" else ft.Container(),

                ft.Container(expand=True),

                # Профиль
                ft.Container(
                    content=ft.Row([
                        ft.Container(
                            content=ft.Text(
                                app_state["user"]["username"][0].upper() if app_state.get("user") else "U",
                                size=16, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE
                            ),
                            width=44, height=44, border_radius=12,
                            gradient=ft.LinearGradient(colors=[colors["accent_pink"], colors["accent_purple"]]),
                            alignment=ft.alignment.center,
                        ),
                        ft.Column([
                            ft.Text(
                                app_state["user"]["username"] if app_state.get("user") else "User",
                                size=14, weight=ft.FontWeight.W_600, color=colors["text_primary"]
                            ),
                            ft.Text(
                                app_state["user"]["role"] if app_state.get("user") else "user",
                                size=12, color=colors["text_muted"]
                            ),
                        ], spacing=2, expand=True),
                        ft.IconButton(
                            ft.Icons.LOGOUT,
                            icon_color=colors["accent_red"],
                            on_click=handle_logout,
                            tooltip=t("logout")
                        ),
                    ], spacing=12),
                    padding=16, bgcolor=colors["bg_card"], border_radius=16,
                ),
            ], spacing=4, scroll=ft.ScrollMode.AUTO),
            width=280, bgcolor=colors["bg_secondary"], padding=24,
            border=ft.border.only(right=ft.BorderSide(1, colors["border_color"])),
        )

    # ==================== СТРАНИЦЫ ====================

    def show_login():
        colors = get_colors()

        username_field = ft.TextField(
            label=t("username"), prefix_icon=ft.Icons.PERSON_OUTLINE,
            border_radius=12, width=350,
        )
        password_field = ft.TextField(
            label=t("password"), prefix_icon=ft.Icons.LOCK_OUTLINE,
            password=True, can_reveal_password=True, border_radius=12, width=350,
        )
        error_text = ft.Text("", color=colors["accent_red"], size=13)

        def do_login(e):
            if not username_field.value or not password_field.value:
                error_text.value = f"❌ {t('fill_all_fields')}"
                page.update()
                return

            success, user_data = login_user(username_field.value, password_field.value)
            if success:
                app_state["logged_in"] = True
                app_state["user"] = user_data
                show_dashboard()
            else:
                error_text.value = f"❌ {t('wrong_credentials')}"
                page.update()

        def go_register(e):
            show_register()

        login_card = ft.Container(
            content=ft.Column([
                ft.Container(
                    content=ft.Row([
                        ft.Container(
                            content=ft.Text("S", size=28, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                            width=56, height=56, border_radius=16,
                            gradient=ft.LinearGradient(colors=[colors["accent_purple"], colors["accent_pink"]]),
                            alignment=ft.alignment.center,
                        ),
                        ft.Column([
                            ft.Text(t("app_title"), size=28, weight=ft.FontWeight.BOLD),
                            ft.Text(t("app_subtitle"), size=12, color=colors["text_muted"]),
                        ], spacing=2)
                    ], spacing=16, alignment=ft.MainAxisAlignment.CENTER),
                    margin=ft.margin.only(bottom=40),
                ),
                ft.Text(t("welcome_back"), size=24, weight=ft.FontWeight.BOLD),
                ft.Text(t("enter_credentials"), size=14, color=colors["text_secondary"]),
                ft.Container(height=30),
                username_field,
                ft.Container(height=16),
                password_field,
                ft.Container(height=8),
                error_text,
                ft.Container(height=24),
                ft.Container(
                    content=ft.Text(t("login"), size=16, weight=ft.FontWeight.W_600, color=ft.Colors.WHITE),
                    width=350, height=50, border_radius=12,
                    gradient=ft.LinearGradient(colors=[colors["accent_purple"], colors["accent_pink"]]),
                    alignment=ft.alignment.center,
                    on_click=do_login,
                    ink=True,
                ),
                ft.Container(height=24),
                ft.Row([
                    ft.Text(t("no_account"), size=14, color=colors["text_secondary"]),
                    ft.TextButton(t("create_account"), on_click=go_register),
                ], alignment=ft.MainAxisAlignment.CENTER),
            ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
            padding=50, border_radius=24, bgcolor=colors["bg_secondary"],
        )

        page.clean()
        page.add(ft.Container(content=login_card, expand=True, alignment=ft.alignment.center))
        update_theme()

    def show_register():
        colors = get_colors()

        username_field = ft.TextField(label=t("username"), width=350)
        email_field = ft.TextField(label=t("email"), width=350)
        password_field = ft.TextField(label=t("password"), password=True, width=350)
        confirm_field = ft.TextField(label=t("confirm_password"), password=True, width=350)
        message_text = ft.Text("", size=13)

        def do_register(e):
            if not all([username_field.value, email_field.value, password_field.value, confirm_field.value]):
                message_text.value = f"❌ {t('fill_all_fields')}"
                message_text.color = colors["accent_red"]
            elif password_field.value != confirm_field.value:
                message_text.value = f"❌ {t('passwords_not_match')}"
                message_text.color = colors["accent_red"]
            else:
                success, msg = register_user(username_field.value, password_field.value, email_field.value)
                if success:
                    message_text.value = f"✅ {t('registration_success')}"
                    message_text.color = colors["accent_green"]
                else:
                    message_text.value = f"❌ {msg}"
                    message_text.color = colors["accent_red"]
            page.update()

        def go_login(e):
            show_login()

        register_card = ft.Container(
            content=ft.Column([
                ft.Text(t("create_account"), size=24, weight=ft.FontWeight.BOLD),
                ft.Container(height=20),
                username_field, ft.Container(height=12),
                email_field, ft.Container(height=12),
                password_field, ft.Container(height=12),
                confirm_field, ft.Container(height=8),
                message_text, ft.Container(height=20),
                ft.Container(
                    content=ft.Text(t("register"), size=16, color=ft.Colors.WHITE),
                    width=350, height=50, border_radius=12,
                    gradient=ft.LinearGradient(colors=[colors["accent_purple"], colors["accent_pink"]]),
                    alignment=ft.alignment.center,
                    on_click=do_register,
                    ink=True,
                ),
                ft.Container(height=20),
                ft.Row([
                    ft.Text(t("have_account"), size=14),
                    ft.TextButton(t("sign_in"), on_click=go_login),
                ], alignment=ft.MainAxisAlignment.CENTER),
            ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
            padding=40, border_radius=24, bgcolor=colors["bg_secondary"],
        )

        page.clean()
        page.add(ft.Container(content=register_card, expand=True, alignment=ft.alignment.center))
        update_theme()

    def show_dashboard():
        colors = get_colors()
        app_state["current_page"] = "dashboard"

        stats = get_stats()
        recent_attacks = get_recent_attacks(5)
        top_ips = get_top_attacking_ips(5)
        attack_dist = get_attack_types_distribution()

        def refresh_dash(e):
            show_dashboard()

        def view_attacks(e):
            navigate_to("attacks")

        header = ft.Container(
            content=ft.Row([
                ft.Column([
                    ft.Text(f"{t('welcome')}, {app_state['user']['username']}", size=32, weight=ft.FontWeight.BOLD),
                    ft.Text(f"{t('system_status')}: {t('stable')}", size=16, color=colors["text_secondary"]),
                ], spacing=8),
                ft.Row([
                    ft.Container(
                        content=ft.Row([
                            ft.Container(width=8, height=8, border_radius=4, bgcolor=colors["accent_green"]),
                            ft.Text(t("live"), size=12, color=colors["accent_green"]),
                        ], spacing=8),
                        padding=ft.padding.symmetric(horizontal=12, vertical=6),
                        border_radius=20,
                        bgcolor=ft.Colors.with_opacity(0.1, colors["accent_green"]),
                    ),
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(ft.Icons.REFRESH, size=18),
                            ft.Text(t("refresh"), size=14),
                        ], spacing=8),
                        padding=ft.padding.symmetric(horizontal=16, vertical=12),
                        border_radius=12,
                        bgcolor=colors["bg_card"],
                        on_click=refresh_dash,
                        ink=True,
                    ),
                ], spacing=12),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            padding=ft.padding.only(bottom=30),
        )

        stats_row = ft.Row([
            create_stat_card(ft.Icons.SHIELD, t("total_attacks"), stats[1], "+18%"),
            create_stat_card(ft.Icons.LOCK, t("blocked_ips"), stats[2], "+24"),
            create_stat_card(ft.Icons.TIMER, t("uptime"), "99.9%", t("stable")),
            create_stat_card(ft.Icons.INSIGHTS, t("processed_logs"), f"{stats[0] // 1000}K" if stats[0] > 0 else "0",
                             "+12%"),
        ], spacing=20)

        # График типов атак
        chart_items = []
        total = sum(count for _, count in attack_dist)
        colors_list = [colors["accent_purple"], colors["accent_pink"], colors["accent_cyan"], colors["accent_yellow"],
                       colors["accent_green"]]

        for idx, (attack_type, count) in enumerate(attack_dist[:5]):
            percentage = round((count / total * 100)) if total > 0 else 0
            chart_items.append(
                ft.Row([
                    ft.Container(width=12, height=12, border_radius=4, bgcolor=colors_list[idx % len(colors_list)]),
                    ft.Text(attack_type, size=13, color=colors["text_secondary"], expand=True),
                    ft.Text(f"{percentage}%", size=13, weight=ft.FontWeight.W_600, color=colors["text_primary"]),
                ], spacing=10)
            )

        attack_chart = ft.Container(
            content=ft.Column([
                ft.Text(t("attack_types"), size=18, weight=ft.FontWeight.BOLD),
                ft.Container(height=20),
                ft.Column(chart_items if chart_items else [ft.Text(t("no_data"), color=colors["text_muted"])],
                          spacing=12),
            ]),
            padding=24, border_radius=20, bgcolor=colors["bg_card"],
            border=ft.border.all(1, colors["border_color"]),
            expand=1,
        )

        # Таблица атак
        attacks_table = ft.Container(
            content=ft.Column([
                ft.Row([
                    ft.Text(t("recent_attacks"), size=18, weight=ft.FontWeight.BOLD),
                    ft.TextButton(f"{t('view_all')} →", on_click=view_attacks),
                ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
                ft.Container(height=16),
                ft.Column([
                              ft.Container(
                                  content=ft.Column([
                                      ft.Row([
                                          ft.Text(f"#{a[0]}", size=12, color=colors["text_muted"], width=40),
                                          ft.Text(str(a[1]), size=14, weight=ft.FontWeight.W_600,
                                                  color=colors["text_primary"], expand=True),
                                      ]),
                                      ft.Row([
                                          ft.Text(str(a[2]), size=12, color=colors["accent_cyan"],
                                                  font_family="monospace"),
                                          ft.Text(str(a[3]), size=12, color=colors["accent_red"]),
                                      ], spacing=16),
                                  ], spacing=4),
                                  padding=12,
                                  bgcolor=colors["bg_secondary"],
                                  border_radius=8,
                              ) for a in recent_attacks[:5]
                          ] if recent_attacks else [ft.Text(t("no_attacks_found"), color=colors["text_muted"])],
                          spacing=8),
            ]),
            padding=24, border_radius=20, bgcolor=colors["bg_card"],
            expand=2,
        )

        # Топ IP
        top_ips_card = ft.Container(
            content=ft.Column([
                ft.Text(t("top_attackers"), size=18, weight=ft.FontWeight.BOLD),
                ft.Container(height=16),
                ft.Column([
                              ft.Container(
                                  content=ft.Row([
                                      ft.Text(f"#{i + 1}", size=12, weight=ft.FontWeight.BOLD,
                                              color=colors["text_primary"], width=30),
                                      ft.Text(str(ip[0]), size=13, color=colors["accent_cyan"], font_family="monospace",
                                              expand=True),
                                      ft.Text(str(ip[1]), size=14, weight=ft.FontWeight.BOLD,
                                              color=colors["accent_red"]),
                                  ], spacing=10),
                                  padding=12,
                                  bgcolor=colors["bg_secondary"],
                                  border_radius=8,
                              ) for i, ip in enumerate(top_ips[:5])
                          ] if top_ips else [ft.Text(t("no_data"), color=colors["text_muted"])], spacing=8),
            ]),
            padding=24, border_radius=20, bgcolor=colors["bg_card"],
            expand=1,
        )

        charts_row = ft.Row([attack_chart], spacing=20)
        tables_row = ft.Row([attacks_table, top_ips_card], spacing=20)

        main_content = ft.Container(
            content=ft.Column(
                [header, stats_row, ft.Container(height=20), charts_row, ft.Container(height=20), tables_row],
                scroll=ft.ScrollMode.AUTO),
            padding=30, expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_attacks_page():
        """СТРАНИЦА АТАК - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "attacks"

        all_alerts = get_all_alerts()

        def go_back(e):
            navigate_to("dashboard")

        def refresh_attacks(e):
            show_attacks_page()

        severity_colors = {
            "High": colors["accent_red"],
            "Medium": colors["accent_yellow"],
            "Low": colors["accent_green"]
        }

        def create_attack_card(alert):
            alert_id = alert[0]
            ip = alert[1]
            attack_type = alert[2]
            severity = alert[3]
            detected_at = str(alert[4])[:19] if len(alert) > 4 else ""

            return ft.Container(
                content=ft.Row([
                    ft.Container(
                        content=ft.Text(str(alert_id), size=14, weight=ft.FontWeight.BOLD,
                                        color=colors["text_primary"]),
                        width=60,
                    ),
                    ft.Column([
                        ft.Text(attack_type, size=16, weight=ft.FontWeight.W_600, color=colors["text_primary"]),
                        ft.Row([
                            ft.Icon(ft.Icons.LOCATION_ON, size=14, color=colors["accent_cyan"]),
                            ft.Text(ip, size=13, color=colors["accent_cyan"], font_family="monospace"),
                        ], spacing=4),
                    ], spacing=4, expand=True),
                    ft.Container(
                        content=ft.Text(severity, size=12, color=severity_colors.get(severity, colors["accent_yellow"]),
                                        weight=ft.FontWeight.W_600),
                        padding=ft.padding.symmetric(horizontal=16, vertical=8),
                        border_radius=20,
                        bgcolor=ft.Colors.with_opacity(0.2, severity_colors.get(severity, colors["accent_yellow"])),
                    ),
                    ft.Column([
                        ft.Icon(ft.Icons.ACCESS_TIME, size=14, color=colors["text_muted"]),
                        ft.Text(detected_at, size=11, color=colors["text_muted"]),
                    ], spacing=4, horizontal_alignment=ft.CrossAxisAlignment.END),
                ], spacing=16, alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
                padding=20,
                bgcolor=colors["bg_card"],
                border_radius=16,
                border=ft.border.all(1, colors["border_color"]),
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back, tooltip=t("back")),
                    ft.Column([
                        ft.Text(t("attacks"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text(f"{len(all_alerts)} {t('total')}", size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
                ft.Container(
                    content=ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                    padding=ft.padding.symmetric(horizontal=16, vertical=12),
                    border_radius=12,
                    bgcolor=colors["bg_card"],
                    on_click=refresh_attacks,
                    ink=True,
                ),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            padding=ft.padding.only(bottom=30),
        )

        alerts_list = ft.Column(
            [create_attack_card(alert) for alert in all_alerts[:100]] if all_alerts else [
                ft.Container(
                    content=ft.Column([
                        ft.Icon(ft.Icons.SHIELD_OUTLINED, size=64, color=colors["text_muted"]),
                        ft.Container(height=16),
                        ft.Text(t("no_attacks_found"), size=18, weight=ft.FontWeight.BOLD),
                        ft.Text("Система защищена", size=14, color=colors["text_muted"]),
                    ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                    padding=60,
                    alignment=ft.alignment.center,
                )
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
        )

        main_content = ft.Container(
            content=ft.Column([header, alerts_list]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_logs_page():
        """СТРАНИЦА ЛОГОВ - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "logs"

        all_logs = get_all_logs()

        def go_back(e):
            navigate_to("dashboard")

        def refresh_logs(e):
            show_logs_page()

        def create_log_row(log):
            log_id = log[0]
            ip = log[1]
            request = str(log[2])[:100] if len(str(log[2])) > 100 else log[2]
            status = log[3]
            timestamp = str(log[4])[:19] if len(log) > 4 else ""

            status_color = colors["accent_green"] if status == 200 else \
                colors["accent_yellow"] if status in [301, 302, 401, 403] else colors["accent_red"]

            return ft.Container(
                content=ft.Row([
                    ft.Text(str(log_id), size=12, color=colors["text_muted"], width=60),
                    ft.Text(ip, size=13, color=colors["accent_cyan"], font_family="monospace", width=140),
                    ft.Text(request, size=12, color=colors["text_secondary"], expand=True),
                    ft.Container(
                        content=ft.Text(str(status), size=12, color=status_color, weight=ft.FontWeight.W_600),
                        padding=ft.padding.symmetric(horizontal=10, vertical=4),
                        border_radius=8,
                        bgcolor=ft.Colors.with_opacity(0.2, status_color),
                        width=70,
                    ),
                    ft.Text(timestamp, size=11, color=colors["text_muted"], width=160),
                ], spacing=16),
                padding=16,
                border=ft.border.only(bottom=ft.BorderSide(1, colors["border_color"])),
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                    ft.Column([
                        ft.Text(t("all_logs"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text(f"{len(all_logs)} {t('total')}", size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
                ft.Container(
                    content=ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                    padding=ft.padding.symmetric(horizontal=16, vertical=12),
                    border_radius=12,
                    bgcolor=colors["bg_card"],
                    on_click=refresh_logs,
                    ink=True,
                ),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            padding=ft.padding.only(bottom=30),
        )

        logs_table = ft.Container(
            content=ft.Column([
                # Заголовок таблицы
                ft.Container(
                    content=ft.Row([
                        ft.Text("ID", size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600, width=60),
                        ft.Text(t("ip_address"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600,
                                width=140),
                        ft.Text(t("request"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600,
                                expand=True),
                        ft.Text(t("status"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600, width=70),
                        ft.Text(t("timestamp"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600,
                                width=160),
                    ], spacing=16),
                    padding=ft.padding.symmetric(horizontal=16, vertical=12),
                    bgcolor=colors["bg_secondary"],
                    border_radius=12,
                ),
                ft.Container(height=8),
                # Логи
                ft.Column(
                    [create_log_row(log) for log in all_logs[:200]] if all_logs else [
                        ft.Container(
                            content=ft.Column([
                                ft.Icon(ft.Icons.DESCRIPTION_OUTLINED, size=64, color=colors["text_muted"]),
                                ft.Container(height=16),
                                ft.Text(t("no_data"), size=18, weight=ft.FontWeight.BOLD),
                            ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                            padding=60,
                            alignment=ft.alignment.center,
                        )
                    ],
                    spacing=0,
                    scroll=ft.ScrollMode.AUTO,
                ),
            ]),
            padding=24,
            border_radius=20,
            bgcolor=colors["bg_card"],
            border=ft.border.all(1, colors["border_color"]),
        )

        main_content = ft.Container(
            content=ft.Column([header, logs_table]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_blacklist_page():
        """СТРАНИЦА ЧЁРНОГО СПИСКА - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "blacklist"

        blacklist_data = get_blacklist()

        def go_back(e):
            navigate_to("dashboard")

        def refresh_bl(e):
            show_blacklist_page()

        def show_add_dialog(e):
            ip_field = ft.TextField(
                label=t("ip_address"),
                hint_text="192.168.1.100",
                width=350,
                border_color=colors["border_color"],
            )
            reason_field = ft.TextField(
                label=t("reason"),
                hint_text="Manual block",
                width=350,
                border_color=colors["border_color"],
            )

            def add_ip(e):
                if ip_field.value:
                    success = insert_to_blacklist(ip_field.value, reason_field.value or "Manual block")
                    if success:
                        dialog.open = False
                        page.update()
                        show_snackbar(f"✅ IP {ip_field.value} {t('blocked')}", colors["accent_green"])
                        show_blacklist_page()
                else:
                    show_snackbar(f"❌ {t('fill_all_fields')}", colors["accent_red"])

            def close_dlg(e):
                dialog.open = False
                page.update()

            dialog = ft.AlertDialog(
                title=ft.Text(t("add_to_blacklist")),
                content=ft.Column([ip_field, ft.Container(height=8), reason_field], tight=True, spacing=8),
                actions=[
                    ft.TextButton(t("cancel"), on_click=close_dlg),
                    ft.ElevatedButton(
                        t("block"),
                        on_click=add_ip,
                        bgcolor=colors["accent_red"],
                        color=ft.Colors.WHITE,
                    ),
                ],
            )

            page.overlay.append(dialog)
            dialog.open = True
            page.update()

        def remove_ip(ip):
            def handler(e):
                success = remove_from_blacklist(ip)
                if success:
                    show_snackbar(f"✅ IP {ip} {t('unblock')}", colors["accent_green"])
                    show_blacklist_page()
                else:
                    show_snackbar(f"❌ {t('error')}", colors["accent_red"])

            return handler

        def create_blacklist_row(item):
            ip = item[0]
            reason = item[1]
            blocked_at = str(item[2])[:19] if len(item) > 2 else ""

            return ft.Container(
                content=ft.Row([
                    ft.Container(
                        content=ft.Icon(ft.Icons.BLOCK, size=20, color=colors["accent_red"]),
                        width=40,
                        height=40,
                        border_radius=10,
                        bgcolor=ft.Colors.with_opacity(0.1, colors["accent_red"]),
                        alignment=ft.alignment.center,
                    ),
                    ft.Column([
                        ft.Text(ip, size=16, weight=ft.FontWeight.W_600, color=colors["text_primary"],
                                font_family="monospace"),
                        ft.Text(reason, size=13, color=colors["text_secondary"]),
                    ], spacing=4, expand=True),
                    ft.Column([
                        ft.Text(t("blocked_at"), size=11, color=colors["text_muted"]),
                        ft.Text(blocked_at, size=12, color=colors["text_muted"]),
                    ], spacing=2, horizontal_alignment=ft.CrossAxisAlignment.END),
                    ft.IconButton(
                        ft.Icons.DELETE_OUTLINE,
                        icon_color=colors["accent_red"],
                        tooltip=t("unblock"),
                        on_click=remove_ip(ip),
                    ),
                ], spacing=16),
                padding=20,
                bgcolor=colors["bg_card"],
                border_radius=16,
                border=ft.border.all(1, colors["border_color"]),
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                    ft.Column([
                        ft.Text(t("blacklist"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text(f"{len(blacklist_data)} {t('blocked_ips')}", size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
                ft.Row([
                    ft.Container(
                        content=ft.Row([ft.Icon(ft.Icons.ADD, size=18, color=ft.Colors.WHITE),
                                        ft.Text(t("add"), color=ft.Colors.WHITE)], spacing=8),
                        padding=ft.padding.symmetric(horizontal=16, vertical=12),
                        border_radius=12,
                        gradient=ft.LinearGradient(colors=[colors["accent_red"], colors["accent_pink"]]),
                        on_click=show_add_dialog,
                        ink=True,
                    ),
                    ft.Container(
                        content=ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                        padding=ft.padding.symmetric(horizontal=16, vertical=12),
                        border_radius=12,
                        bgcolor=colors["bg_card"],
                        on_click=refresh_bl,
                        ink=True,
                    ),
                ], spacing=12),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            padding=ft.padding.only(bottom=30),
        )

        bl_list = ft.Column(
            [create_blacklist_row(item) for item in blacklist_data] if blacklist_data else [
                ft.Container(
                    content=ft.Column([
                        ft.Icon(ft.Icons.BLOCK_OUTLINED, size=64, color=colors["text_muted"]),
                        ft.Container(height=16),
                        ft.Text(t("no_data"), size=18, weight=ft.FontWeight.BOLD),
                        ft.Container(height=8),
                        ft.Text(f"Нажмите '+' {t('add_to_blacklist')}", size=14, color=colors["text_muted"]),
                    ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                    padding=60,
                    alignment=ft.alignment.center,
                )
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
        )

        main_content = ft.Container(
            content=ft.Column([header, bl_list]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_geo_map_page():
        """СТРАНИЦА GEO КАРТЫ - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "geo_map"

        def go_back(e):
            navigate_to("dashboard")

        def refresh_map(e):
            show_geo_map_page()

        # Получаем статистику по странам (симуляция)
        country_stats = [
            ("Russia", 156, colors["accent_red"]),
            ("China", 89, colors["accent_yellow"]),
            ("USA", 67, colors["accent_blue"]),
            ("Germany", 45, colors["accent_green"]),
            ("France", 34, colors["accent_purple"]),
            ("Brazil", 28, colors["accent_pink"]),
            ("India", 23, colors["accent_cyan"]),
        ]

        def create_country_card(country, count, color):
            return ft.Container(
                content=ft.Row([
                    ft.Container(
                        content=ft.Icon(ft.Icons.LOCATION_ON, size=20, color=color),
                        width=40,
                        height=40,
                        border_radius=10,
                        bgcolor=ft.Colors.with_opacity(0.1, color),
                        alignment=ft.alignment.center,
                    ),
                    ft.Column([
                        ft.Text(country, size=16, weight=ft.FontWeight.W_600),
                        ft.Text(f"{count} {t('requests')}", size=13, color=colors["text_secondary"]),
                    ], spacing=4, expand=True),
                    ft.Text(str(count), size=24, weight=ft.FontWeight.BOLD, color=color),
                ], spacing=16),
                padding=20,
                bgcolor=colors["bg_card"],
                border_radius=16,
                border=ft.border.all(1, colors["border_color"]),
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                    ft.Column([
                        ft.Text(t("geo_map"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text(t("attacks_by_country"), size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
                ft.Container(
                    content=ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                    padding=ft.padding.symmetric(horizontal=16, vertical=12),
                    border_radius=12,
                    bgcolor=colors["bg_card"],
                    on_click=refresh_map,
                    ink=True,
                ),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            padding=ft.padding.only(bottom=30),
        )

        # Карта-заглушка
        map_placeholder = ft.Container(
            content=ft.Column([
                ft.Icon(ft.Icons.PUBLIC, size=120, color=colors["text_muted"]),
                ft.Container(height=16),
                ft.Text(t("attack_map"), size=20, weight=ft.FontWeight.BOLD),
                ft.Text("Интерактивная карта атак", size=14, color=colors["text_secondary"]),
                ft.Container(height=20),
                ft.Text("🌍 Визуализация в реальном времени", size=13, color=colors["text_muted"]),
            ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
            padding=60,
            bgcolor=colors["bg_card"],
            border_radius=20,
            border=ft.border.all(1, colors["border_color"]),
            alignment=ft.alignment.center,
        )

        country_list = ft.Column(
            [create_country_card(country, count, color) for country, count, color in country_stats],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
        )

        content_row = ft.Row([
            map_placeholder,
            ft.Container(width=20),
            ft.Container(
                content=ft.Column([
                    ft.Text(t("attacks_by_country"), size=18, weight=ft.FontWeight.BOLD),
                    ft.Container(height=16),
                    country_list,
                ]),
                padding=24,
                bgcolor=colors["bg_card"],
                border_radius=20,
                border=ft.border.all(1, colors["border_color"]),
                width=400,
            ),
        ], spacing=20, expand=True)

        main_content = ft.Container(
            content=ft.Column([header, content_row]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_reports_page():
        """СТРАНИЦА ОТЧЁТОВ - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "reports"

        def go_back(e):
            navigate_to("dashboard")

        def generate_report(report_type):
            def handler(e):
                show_snackbar(f"📊 Создание отчёта: {report_type}", colors["accent_blue"])

            return handler

        def create_report_card(icon, title, description, report_type):
            return ft.Container(
                content=ft.Column([
                    ft.Container(
                        content=ft.Icon(icon, size=40, color=colors["accent_purple"]),
                        width=80,
                        height=80,
                        border_radius=16,
                        bgcolor=ft.Colors.with_opacity(0.1, colors["accent_purple"]),
                        alignment=ft.alignment.center,
                    ),
                    ft.Container(height=16),
                    ft.Text(title, size=18, weight=ft.FontWeight.BOLD),
                    ft.Text(description, size=13, color=colors["text_secondary"]),
                    ft.Container(height=16),
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(ft.Icons.DOWNLOAD, size=18, color=ft.Colors.WHITE),
                            ft.Text(t("generate_report"), color=ft.Colors.WHITE),
                        ], spacing=8, alignment=ft.MainAxisAlignment.CENTER),
                        padding=ft.padding.symmetric(horizontal=20, vertical=12),
                        border_radius=12,
                        gradient=ft.LinearGradient(colors=[colors["accent_purple"], colors["accent_pink"]]),
                        on_click=generate_report(report_type),
                        ink=True,
                    ),
                ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                padding=30,
                bgcolor=colors["bg_card"],
                border_radius=20,
                border=ft.border.all(1, colors["border_color"]),
                expand=True,
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                    ft.Column([
                        ft.Text(t("reports"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text("Генерация отчётов безопасности", size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
            ]),
            padding=ft.padding.only(bottom=30),
        )

        reports_row = ft.Row([
            create_report_card(
                ft.Icons.TODAY,
                t("daily_report"),
                "Отчёт за текущий день",
                "daily"
            ),
            create_report_card(
                ft.Icons.DATE_RANGE,
                t("weekly_report"),
                "Отчёт за текущую неделю",
                "weekly"
            ),
            create_report_card(
                ft.Icons.CALENDAR_MONTH,
                t("monthly_report"),
                "Отчёт за текущий месяц",
                "monthly"
            ),
        ], spacing=20)

        export_section = ft.Container(
            content=ft.Column([
                ft.Text("Экспорт данных", size=20, weight=ft.FontWeight.BOLD),
                ft.Container(height=16),
                ft.Row([
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(ft.Icons.PICTURE_AS_PDF, size=20, color=ft.Colors.WHITE),
                            ft.Text(t("export_pdf"), color=ft.Colors.WHITE),
                        ], spacing=8),
                        padding=ft.padding.symmetric(horizontal=24, vertical=14),
                        border_radius=12,
                        bgcolor=colors["accent_red"],
                        on_click=lambda e: show_snackbar("📄 Экспорт PDF", colors["accent_red"]),
                        ink=True,
                    ),
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(ft.Icons.TABLE_CHART, size=20, color=ft.Colors.WHITE),
                            ft.Text(t("export_excel"), color=ft.Colors.WHITE),
                        ], spacing=8),
                        padding=ft.padding.symmetric(horizontal=24, vertical=14),
                        border_radius=12,
                        bgcolor=colors["accent_green"],
                        on_click=lambda e: show_snackbar("📊 Экспорт Excel", colors["accent_green"]),
                        ink=True,
                    ),
                ], spacing=16),
            ]),
            padding=30,
            bgcolor=colors["bg_card"],
            border_radius=20,
            border=ft.border.all(1, colors["border_color"]),
        )

        main_content = ft.Container(
            content=ft.Column([
                header,
                reports_row,
                ft.Container(height=20),
                export_section,
            ]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_alerts_page():
        """СТРАНИЦА УВЕДОМЛЕНИЙ - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "alerts"

        def go_back(e):
            navigate_to("dashboard")

        # Симуляция уведомлений
        notifications = [
            ("critical", "DDoS Attack Detected", "192.168.1.100 - 1000 req/sec", "2 мин назад", colors["accent_red"]),
            ("warning", "Multiple Failed Login Attempts", "admin user - 5 attempts", "15 мин назад",
             colors["accent_yellow"]),
            ("info", "System Update Available", "Security patches ready", "1 час назад", colors["accent_blue"]),
            ("critical", "SQL Injection Blocked", "IP: 10.0.0.50", "2 часа назад", colors["accent_red"]),
            ("warning", "High Memory Usage", "85% memory used", "3 часа назад", colors["accent_yellow"]),
        ]

        def create_alert_card(severity, title, description, time, color):
            icons_map = {
                "critical": ft.Icons.ERROR,
                "warning": ft.Icons.WARNING,
                "info": ft.Icons.INFO,
            }

            return ft.Container(
                content=ft.Row([
                    ft.Container(
                        content=ft.Icon(icons_map.get(severity, ft.Icons.INFO), size=24, color=color),
                        width=50,
                        height=50,
                        border_radius=12,
                        bgcolor=ft.Colors.with_opacity(0.1, color),
                        alignment=ft.alignment.center,
                    ),
                    ft.Column([
                        ft.Text(title, size=16, weight=ft.FontWeight.W_600),
                        ft.Text(description, size=13, color=colors["text_secondary"]),
                    ], spacing=4, expand=True),
                    ft.Column([
                        ft.Text(severity.upper(), size=11, color=color, weight=ft.FontWeight.W_600),
                        ft.Text(time, size=11, color=colors["text_muted"]),
                    ], spacing=4, horizontal_alignment=ft.CrossAxisAlignment.END),
                ], spacing=16),
                padding=20,
                bgcolor=colors["bg_card"],
                border_radius=16,
                border=ft.border.all(1, colors["border_color"]),
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                    ft.Column([
                        ft.Text(t("all_alerts"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text(f"{len(notifications)} активных уведомлений", size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
            ]),
            padding=ft.padding.only(bottom=30),
        )

        alerts_list = ft.Column(
            [create_alert_card(sev, title, desc, time, color) for sev, title, desc, time, color in notifications],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
        )

        main_content = ft.Container(
            content=ft.Column([header, alerts_list]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_admin_panel():
        """АДМИН ПАНЕЛЬ - Полная версия"""
        colors = get_colors()
        app_state["current_page"] = "admin"

        conn = get_connection()
        db_status = t("online") if conn else t("offline")
        db_color = colors["accent_green"] if conn else colors["accent_red"]
        if conn:
            conn.close()

        def go_back(e):
            navigate_to("dashboard")

        def refresh_admin(e):
            show_admin_panel()

        def create_status_card(title, status, color, icon):
            return ft.Container(
                content=ft.Column([
                    ft.Container(
                        content=ft.Icon(icon, size=32, color=color),
                        width=64,
                        height=64,
                        border_radius=16,
                        bgcolor=ft.Colors.with_opacity(0.1, color),
                        alignment=ft.alignment.center,
                    ),
                    ft.Container(height=12),
                    ft.Text(title, size=14, color=colors["text_secondary"]),
                    ft.Row([
                        ft.Container(width=10, height=10, border_radius=5, bgcolor=color),
                        ft.Text(status, size=16, weight=ft.FontWeight.W_600, color=color),
                    ], spacing=8),
                ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                padding=24,
                bgcolor=colors["bg_card"],
                border_radius=16,
                border=ft.border.all(1, colors["border_color"]),
                expand=True,
            )

        # Получение пользователей (симуляция)
        def get_users_list():
            try:
                conn = get_connection()
                if not conn:
                    return []
                cur = conn.cursor()
                cur.execute("SELECT id, username, email, role, created_at FROM users ORDER BY id DESC LIMIT 50")
                users = cur.fetchall()
                cur.close()
                conn.close()
                return users
            except:
                return []

        users = get_users_list()

        def create_user_row(user):
            user_id, username, email, role, created_at = user

            role_color = colors["accent_purple"] if role == "admin" else colors["accent_blue"]

            return ft.Container(
                content=ft.Row([
                    ft.Text(str(user_id), size=12, color=colors["text_muted"], width=50),
                    ft.Container(
                        content=ft.Text(username[0].upper(), size=14, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                        width=36,
                        height=36,
                        border_radius=10,
                        bgcolor=role_color,
                        alignment=ft.alignment.center,
                    ),
                    ft.Column([
                        ft.Text(username, size=14, weight=ft.FontWeight.W_600),
                        ft.Text(email or "No email", size=12, color=colors["text_secondary"]),
                    ], spacing=2, expand=True),
                    ft.Container(
                        content=ft.Text(t(role), size=12, color=role_color, weight=ft.FontWeight.W_600),
                        padding=ft.padding.symmetric(horizontal=12, vertical=6),
                        border_radius=20,
                        bgcolor=ft.Colors.with_opacity(0.1, role_color),
                    ),
                    ft.Text(str(created_at)[:10] if created_at else "", size=12, color=colors["text_muted"], width=100),
                ], spacing=16),
                padding=16,
                border=ft.border.only(bottom=ft.BorderSide(1, colors["border_color"])),
            )

        header = ft.Container(
            content=ft.Row([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                    ft.Column([
                        ft.Text(t("admin_panel"), size=28, weight=ft.FontWeight.BOLD),
                        ft.Text(t("system_status"), size=14, color=colors["text_secondary"]),
                    ], spacing=4),
                ], spacing=16),
                ft.Container(
                    content=ft.Row([ft.Icon(ft.Icons.REFRESH, size=18), ft.Text(t("refresh"))], spacing=8),
                    padding=ft.padding.symmetric(horizontal=16, vertical=12),
                    border_radius=12,
                    bgcolor=colors["bg_card"],
                    on_click=refresh_admin,
                    ink=True,
                ),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            padding=ft.padding.only(bottom=30),
        )

        status_row = ft.Row([
            create_status_card(t("database"), db_status, db_color, ft.Icons.STORAGE),
            create_status_card(t("parser_status"), t("active"), colors["accent_green"], ft.Icons.ANALYTICS),
            create_status_card(t("api_status"), t("active"), colors["accent_green"], ft.Icons.API),
            create_status_card("System", t("stable"), colors["accent_green"], ft.Icons.COMPUTER),
        ], spacing=20)

        users_table = ft.Container(
            content=ft.Column([
                ft.Text(t("users"), size=20, weight=ft.FontWeight.BOLD),
                ft.Container(height=16),
                # Заголовок таблицы
                ft.Container(
                    content=ft.Row([
                        ft.Text("ID", size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600, width=50),
                        ft.Text("", width=36),
                        ft.Text(t("username"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600,
                                expand=True),
                        ft.Text(t("role"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600, width=120),
                        ft.Text(t("created_at"), size=12, color=colors["text_muted"], weight=ft.FontWeight.W_600,
                                width=100),
                    ], spacing=16),
                    padding=ft.padding.symmetric(horizontal=16, vertical=12),
                    bgcolor=colors["bg_secondary"],
                    border_radius=12,
                ),
                ft.Container(height=8),
                ft.Column(
                    [create_user_row(user) for user in users] if users else [
                        ft.Container(
                            content=ft.Text(t("no_data"), color=colors["text_muted"]),
                            padding=40,
                            alignment=ft.alignment.center,
                        )
                    ],
                    spacing=0,
                    scroll=ft.ScrollMode.AUTO,
                ),
            ]),
            padding=24,
            bgcolor=colors["bg_card"],
            border_radius=20,
            border=ft.border.all(1, colors["border_color"]),
        )

        main_content = ft.Container(
            content=ft.Column([
                header,
                status_row,
                ft.Container(height=20),
                users_table,
            ], scroll=ft.ScrollMode.AUTO),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_coming_soon(page_name):
        """Заглушка для страниц в разработке"""
        colors = get_colors()
        app_state["current_page"] = page_name

        def go_back(e):
            navigate_to("dashboard")

        icons_map = {
            "log_analyzer": ft.Icons.ANALYTICS_OUTLINED,
        }

        header = ft.Container(
            content=ft.Row([
                ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                ft.Text(t(page_name), size=28, weight=ft.FontWeight.BOLD),
            ], spacing=16),
            padding=ft.padding.only(bottom=30),
        )

        content = ft.Container(
            content=ft.Column([
                ft.Icon(icons_map.get(page_name, ft.Icons.CONSTRUCTION), size=80, color=colors["text_muted"]),
                ft.Container(height=24),
                ft.Text(t("coming_soon"), size=24, weight=ft.FontWeight.BOLD),
                ft.Text(t("feature_not_available"), size=16, color=colors["text_secondary"]),
            ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
            padding=80,
            alignment=ft.alignment.center,
            expand=True,
        )

        main_content = ft.Container(
            content=ft.Column([header, content]),
            padding=30,
            expand=True,
        )

        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    def show_settings():
        colors = get_colors()
        app_state["current_page"] = "settings"

        def go_back(e):
            navigate_to("dashboard")

        def change_theme(e):
            app_state["theme"] = "light" if app_state["theme"] == "dark" else "dark"
            show_settings()

        def change_lang(lang):
            def handler(e):
                app_state["language"] = lang
                show_settings()

            return handler

        header = ft.Container(
            content=ft.Row([
                ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                ft.Text(t("settings"), size=28, weight=ft.FontWeight.BOLD),
            ], spacing=16),
            padding=ft.padding.only(bottom=30),
        )

        theme_switch = ft.Switch(value=app_state["theme"] == "dark", on_change=change_theme,
                                 active_color=colors["accent_purple"])

        content = ft.Column([
            header,
            ft.Container(
                content=ft.Column([
                    ft.Row(
                        [ft.Icon(ft.Icons.BRIGHTNESS_6, color=colors["accent_purple"]), ft.Text(t("theme"), size=18)],
                        spacing=12),
                    ft.Container(height=16),
                    ft.Row([ft.Text(t("light_mode")), theme_switch, ft.Text(t("dark_mode"))], spacing=16),
                ]),
                padding=24, border_radius=20, bgcolor=colors["bg_card"],
                border=ft.border.all(1, colors["border_color"]),
            ),
            ft.Container(height=20),
            ft.Container(
                content=ft.Column([
                    ft.Row([ft.Icon(ft.Icons.LANGUAGE, color=colors["accent_purple"]), ft.Text(t("language"), size=18)],
                           spacing=12),
                    ft.Container(height=16),
                    ft.Row([
                        ft.Container(
                            content=ft.Text("Русский",
                                            color=ft.Colors.WHITE if app_state["language"] == "ru" else colors[
                                                "text_secondary"]),
                            padding=ft.padding.symmetric(horizontal=24, vertical=12),
                            border_radius=12,
                            bgcolor=colors["accent_purple"] if app_state["language"] == "ru" else colors[
                                "bg_secondary"],
                            on_click=change_lang("ru"),
                            ink=True,
                        ),
                        ft.Container(
                            content=ft.Text("English",
                                            color=ft.Colors.WHITE if app_state["language"] == "en" else colors[
                                                "text_secondary"]),
                            padding=ft.padding.symmetric(horizontal=24, vertical=12),
                            border_radius=12,
                            bgcolor=colors["accent_purple"] if app_state["language"] == "en" else colors[
                                "bg_secondary"],
                            on_click=change_lang("en"),
                            ink=True,
                        ),
                    ], spacing=12),
                ]),
                padding=24, border_radius=20, bgcolor=colors["bg_card"],
                border=ft.border.all(1, colors["border_color"]),
            ),
        ], scroll=ft.ScrollMode.AUTO)

        main_content = ft.Container(content=content, padding=30, expand=True)
        sidebar = create_sidebar()

        page.clean()
        page.add(ft.Row([sidebar, main_content], expand=True, spacing=0))
        update_theme()

    # Старт
    show_login()


if __name__ == "__main__":
    ft.app(target=main)