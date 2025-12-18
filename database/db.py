import psycopg2
import hashlib
import sys
import os

# --- Настройка путей для импорта config.py из корня ---
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.append(parent_dir)

try:
    from config import DB_CONFIG
except ImportError:
    print("⚠️ Ошибка: Не найден файл config.py! Убедитесь, что он существует в корне проекта.")
    DB_CONFIG = {}


# ==================== ПОДКЛЮЧЕНИЕ ====================

def get_connection():
    """
    Создает и возвращает подключение к базе данных PostgreSQL.
    Использует настройки из config.py.
    """
    try:
        conn = psycopg2.connect(
            dbname=DB_CONFIG.get('dbname', 'saqshy'),
            user=DB_CONFIG.get('user', 'postgres'),
            password=DB_CONFIG.get('password', ''),
            host=DB_CONFIG.get('host', 'localhost'),
            port=DB_CONFIG.get('port', '5432')
        )
        return conn
    except Exception as e:
        print(f"❌ Ошибка подключения к БД: {e}")
        return None


def init_db():
    """
    Инициализация базы данных: чтение schema.sql и создание таблиц.
    """
    print("⚙️ Настройка базы данных...")
    conn = get_connection()
    if not conn:
        print("❌ Не удалось подключиться для инициализации.")
        return

    try:
        schema_path = os.path.join(parent_dir, 'schema.sql')
        if not os.path.exists(schema_path):
            print(f"⚠️ Файл {schema_path} не найден.")
            return

        with open(schema_path, 'r', encoding='utf-8') as f:
            schema_sql = f.read()

        cur = conn.cursor()
        cur.execute(schema_sql)
        conn.commit()
        cur.close()
        print("✅ Таблицы успешно созданы/обновлены (schema.sql выполнен).")
    except Exception as e:
        print(f"❌ Ошибка при выполнении schema.sql: {e}")
    finally:
        if conn:
            conn.close()


# ==================== АВТОРИЗАЦИЯ (USER AUTH) ====================

def hash_password(password):
    """Хеширование пароля (SHA-256)"""
    return hashlib.sha256(password.encode()).hexdigest()


def register_user(username, password, email=""):
    """Регистрация нового пользователя"""
    conn = get_connection()
    if not conn:
        return False, "Ошибка подключения к БД"

    try:
        cur = conn.cursor()
        password_hash = hash_password(password)

        # Проверка на существование пользователя
        cur.execute("SELECT username FROM users WHERE username = %s", (username,))
        if cur.fetchone():
            cur.close()
            conn.close()
            return False, "Пользователь с таким именем уже существует"

        # Вставка нового пользователя
        cur.execute(
            "INSERT INTO users (username, password_hash, email, role) VALUES (%s, %s, %s, %s)",
            (username, password_hash, email, "user")
        )
        conn.commit()
        cur.close()
        return True, "Регистрация успешна"
    except Exception as e:
        print(f"Register error: {e}")
        return False, str(e)
    finally:
        if conn:
            conn.close()


def login_user(username, password):
    """Вход пользователя в систему"""
    conn = get_connection()
    if not conn:
        return False, None

    try:
        cur = conn.cursor()
        password_hash = hash_password(password)

        cur.execute(
            "SELECT id, username, role, email FROM users WHERE username = %s AND password_hash = %s",
            (username, password_hash)
        )
        result = cur.fetchone()

        if result:
            user_data = {
                "id": result[0],
                "username": result[1],
                "role": result[2],
                "email": result[3] or ""
            }
            return True, user_data

        return False, None
    except Exception as e:
        print(f"Login error: {e}")
        return False, None
    finally:
        if cur: cur.close()
        if conn: conn.close()


def get_user_by_id(user_id):
    """Получение данных пользователя по ID"""
    conn = get_connection()
    if not conn:
        return None

    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, username, email, role, created_at FROM users WHERE id = %s",
            (user_id,)
        )
        result = cur.fetchone()

        if result:
            return {
                "id": result[0],
                "username": result[1],
                "email": result[2] or "",
                "role": result[3],
                "created_at": str(result[4])[:10] if result[4] else ""
            }
        return None
    except Exception as e:
        print(f"Get user error: {e}")
        return None
    finally:
        if cur: cur.close()
        if conn: conn.close()


# Для быстрого тестирования подключения при запуске файла напрямую
if __name__ == "__main__":
    print("🔍 Проверка подключения...")
    test_conn = get_connection()
    if test_conn:
        print("🚀 Подключение к PostgreSQL работает успешно!")
        test_conn.close()
    else:
        print("💀 Подключение не удалось. Проверьте config.py")