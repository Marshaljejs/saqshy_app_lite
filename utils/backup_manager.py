import os
import subprocess
from datetime import datetime
import shutil
from config import BACKUP_CONFIG, DB_CONFIG, BACKUP_DIR


class BackupManager:
    def __init__(self):
        self.backup_dir = BACKUP_DIR
        self.enabled = BACKUP_CONFIG['enabled']
        self.keep_backups = BACKUP_CONFIG['keep_backups']

    def create_database_backup(self):
        """Создать бэкап PostgreSQL базы"""
        if not self.enabled:
            return None

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_filename = f"saqshy_db_backup_{timestamp}.sql"
        backup_path = os.path.join(self.backup_dir, backup_filename)

        try:
            # Команда pg_dump
            env = os.environ.copy()
            env['PGPASSWORD'] = DB_CONFIG['password']

            command = [
                'pg_dump',
                '-h', DB_CONFIG['host'],
                '-p', str(DB_CONFIG['port']),
                '-U', DB_CONFIG['user'],
                '-d', DB_CONFIG['dbname'],
                '-f', backup_path
            ]

            subprocess.run(command, env=env, check=True, capture_output=True)

            print(f"✓ Бэкап создан: {backup_filename}")

            # Очистка старых бэкапов
            self.cleanup_old_backups()

            return backup_path

        except subprocess.CalledProcessError as e:
            print(f"Ошибка бэкапа: {e}")
            return None
        except Exception as e:
            print(f"Ошибка: {e}")
            return None

    def cleanup_old_backups(self):
        """Удалить старые бэкапы"""
        try:
            backups = []
            for filename in os.listdir(self.backup_dir):
                if filename.startswith('saqshy_db_backup_') and filename.endswith('.sql'):
                    filepath = os.path.join(self.backup_dir, filename)
                    backups.append((filepath, os.path.getctime(filepath)))

            # Сортировка по времени создания
            backups.sort(key=lambda x: x[1], reverse=True)

            # Удалить старые
            if len(backups) > self.keep_backups:
                for backup_path, _ in backups[self.keep_backups:]:
                    os.remove(backup_path)
                    print(f"✓ Удален старый бэкап: {os.path.basename(backup_path)}")

        except Exception as e:
            print(f"Ошибка очистки бэкапов: {e}")

    def restore_backup(self, backup_filename):
        """Восстановить базу из бэкапа"""
        backup_path = os.path.join(self.backup_dir, backup_filename)

        if not os.path.exists(backup_path):
            print(f"Бэкап не найден: {backup_filename}")
            return False

        try:
            env = os.environ.copy()
            env['PGPASSWORD'] = DB_CONFIG['password']

            command = [
                'psql',
                '-h', DB_CONFIG['host'],
                '-p', str(DB_CONFIG['port']),
                '-U', DB_CONFIG['user'],
                '-d', DB_CONFIG['dbname'],
                '-f', backup_path
            ]

            subprocess.run(command, env=env, check=True, capture_output=True)

            print(f"✓ База восстановлена из: {backup_filename}")
            return True

        except Exception as e:
            print(f"Ошибка восстановления: {e}")
            return False

    def list_backups(self):
        """Получить список всех бэкапов"""
        backups = []

        try:
            for filename in os.listdir(self.backup_dir):
                if filename.startswith('saqshy_db_backup_') and filename.endswith('.sql'):
                    filepath = os.path.join(self.backup_dir, filename)
                    size = os.path.getsize(filepath)
                    created = datetime.fromtimestamp(os.path.getctime(filepath))

                    backups.append({
                        'filename': filename,
                        'size': size,
                        'created': created.strftime('%Y-%m-%d %H:%M:%S')
                    })

            backups.sort(key=lambda x: x['created'], reverse=True)

        except Exception as e:
            print(f"Ошибка получения списка: {e}")

        return backups


# Глобальный экземпляр
backup_manager = BackupManager()