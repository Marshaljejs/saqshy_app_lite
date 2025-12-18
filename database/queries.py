from database.db import get_connection

def insert_log(ip_address, request_url, status_code, user_agent=None):
    """Вставить новый лог и вернуть его ID"""
    conn = get_connection()
    if not conn:
        print("❌ Нет подключения к БД")
        return None

    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO logs (ip_address, request_url, status_code, user_agent)
            VALUES (%s, %s, %s, %s)
            RETURNING id;
        """, (ip_address, request_url, status_code, user_agent))

        log_id = cur.fetchone()[0]
        conn.commit()
        print(f"✅ Лог сохранен, ID: {log_id}")
        return log_id
    except Exception as e:
        print(f"❌ Ошибка сохранения лога: {e}")
        conn.rollback()
        return None
    finally:
        cur.close()
        conn.close()

def insert_alert(log_id, attack_type, severity="Medium", ip_address=None):
    """Вставить новый алерт"""
    conn = get_connection()
    if not conn:
        return None

    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO alerts (log_id, ip_address, attack_type, severity)
            VALUES (%s, %s, %s, %s)
            RETURNING id;
        """, (log_id, ip_address, attack_type, severity))

        alert_id = cur.fetchone()[0]
        conn.commit()
        print(f"✅ Алерт сохранен, ID: {alert_id}, Тип: {attack_type}")
        return alert_id
    except Exception as e:
        print(f"❌ Ошибка сохранения алерта: {e}")
        conn.rollback()
        return None
    finally:
        cur.close()
        conn.close()

def get_all_logs():
    """Получить все логи"""
    conn = get_connection()
    if not conn:
        return []

    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 100;")
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Логтар қатесі: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_all_alerts():
    """Получить все алерты"""
    conn = get_connection()
    if not conn:
        return []

    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100;")
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Alerts қатесі: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_recent_alerts(limit=10):
    """Получить последние алерты"""
    conn = get_connection()
    if not conn:
        return []

    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, ip_address, attack_type, severity, detected_at 
            FROM alerts 
            ORDER BY id DESC 
            LIMIT %s;
        """, (limit,))
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Recent alerts қатесі: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_stats():
    """Получить общую статистику"""
    conn = get_connection()
    if not conn:
        return (0, 0, 0)

    try:
        cur = conn.cursor()

        cur.execute("SELECT COUNT(*) FROM logs;")
        total_logs = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts;")
        total_alerts = cur.fetchone()[0]

        cur.execute("SELECT COUNT(DISTINCT ip_address) FROM alerts WHERE attack_type LIKE '%DDoS%';")
        ddos_ips = cur.fetchone()[0]

        return (total_logs, total_alerts, ddos_ips)

    except Exception as e:
        print(f"Stats қатесі: {e}")
        return (0, 0, 0)
    finally:
        cur.close()
        conn.close()


def get_weekly_stats():
    """Получить статистику за неделю"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT DATE(detected_at) as day, 
                   COUNT(CASE WHEN severity = 'High' THEN 1 END) as critical,
                   COUNT(CASE WHEN severity = 'Medium' THEN 1 END) as warning, 
                   COUNT(CASE WHEN severity = 'Low' THEN 1 END) as info
            FROM alerts 
            WHERE detected_at > NOW() - INTERVAL '7 days' 
            GROUP BY DATE(detected_at) 
            ORDER BY day
        """)
        results = cur.fetchall()
        return results
    except Exception as e:
        print(f"Weekly stats ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_recent_attacks(limit=10):
    """Получить последние атаки с деталями"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT TO_CHAR(a.detected_at, 'HH24:MI') as time, 
                   a.attack_type, 
                   a.ip_address, 
                   a.severity,
                   CASE WHEN b.ip_address IS NOT NULL THEN 'Blocked' ELSE 'Detected' END as status
            FROM alerts a 
            LEFT JOIN blacklist b ON a.ip_address = b.ip_address 
            ORDER BY a.detected_at DESC 
            LIMIT %s
        """, (limit,))
        results = cur.fetchall()
        return results
    except Exception as e:
        print(f"Recent attacks ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def delete_old_logs(days=30):
    """Удалить старые логи"""
    conn = get_connection()
    if not conn:
        return False

    try:
        cur = conn.cursor()
        cur.execute("""
            DELETE FROM logs 
            WHERE log_timestamp < NOW() - INTERVAL '%s days';
        """, (days,))
        conn.commit()
        return True
    except Exception as e:
        print(f"Delete қатесі: {e}")
        conn.rollback()
        return False
    finally:
        cur.close()
        conn.close()


# === РАСШИРЕННЫЕ ФУНКЦИИ ===

def get_all_users():
    """Получить всех пользователей"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, username, email, role, created_at FROM users ORDER BY id DESC")
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Users ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_top_attacking_ips(limit=10):
    """Получить топ атакующих IP"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT ip_address, COUNT(*) as attack_count
            FROM alerts
            GROUP BY ip_address
            ORDER BY attack_count DESC
            LIMIT %s
        """, (limit,))
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Top IPs ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_attack_types_distribution():
    """Получить распределение типов атак"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT attack_type, COUNT(*) as count
            FROM alerts
            GROUP BY attack_type
            ORDER BY count DESC
        """)
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Distribution ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def get_hourly_attack_stats(hours=24):
    """Получить статистику атак по часам"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT 
                EXTRACT(HOUR FROM detected_at) as hour,
                COUNT(*) as count
            FROM alerts
            WHERE detected_at > NOW() - INTERVAL '%s hours'
            GROUP BY hour
            ORDER BY hour
        """, (hours,))
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Hourly stats ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def insert_to_blacklist(ip_address, reason, user_id=None):
    """Добавить IP в черный список"""
    conn = get_connection()
    if not conn:
        return False
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO blacklist (ip_address, reason, user_id)
            VALUES (%s, %s, %s)
            ON CONFLICT (ip_address) DO NOTHING
        """, (ip_address, reason, user_id))
        conn.commit()
        return True
    except Exception as e:
        print(f"Blacklist ошибка: {e}")
        conn.rollback()
        return False
    finally:
        cur.close()
        conn.close()


def remove_from_blacklist(ip_address):
    """Удалить IP из черного списка"""
    conn = get_connection()
    if not conn:
        return False
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM blacklist WHERE ip_address = %s", (ip_address,))
        conn.commit()
        return True
    except Exception as e:
        print(f"Remove blacklist ошибка: {e}")
        conn.rollback()
        return False
    finally:
        cur.close()
        conn.close()


def get_blacklist():
    """Получить весь черный список"""
    conn = get_connection()
    if not conn:
        return []
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT ip_address, reason, blocked_at
            FROM blacklist
            ORDER BY blocked_at DESC
        """)
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Get blacklist ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def search_logs(ip=None, attack_type=None, start_date=None, end_date=None, limit=100):
    """Поиск логов с фильтрами"""
    conn = get_connection()
    if not conn:
        return []

    try:
        cur = conn.cursor()
        query = """
            SELECT l.id, l.ip_address, l.request_url, l.status_code, l.log_timestamp
            FROM logs l
            WHERE 1=1
        """
        params = []

        if ip:
            query += " AND l.ip_address = %s"
            params.append(ip)

        if start_date:
            query += " AND l.log_timestamp >= %s"
            params.append(start_date)

        if end_date:
            query += " AND l.log_timestamp <= %s"
            params.append(end_date)

        query += " ORDER BY l.log_timestamp DESC LIMIT %s"
        params.append(limit)

        cur.execute(query, params)
        rows = cur.fetchall()
        return rows
    except Exception as e:
        print(f"Search ошибка: {e}")
        return []
    finally:
        cur.close()
        conn.close()