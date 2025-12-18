DROP TABLE IF EXISTS reports CASCADE;
DROP TABLE IF EXISTS blacklist CASCADE;
DROP TABLE IF EXISTS alerts CASCADE;
DROP TABLE IF EXISTS logs CASCADE;
DROP TABLE IF EXISTS users CASCADE;

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email VARCHAR(100),
    role VARCHAR(20) DEFAULT 'user',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE logs (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(50) NOT NULL,
    request_url TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    user_agent TEXT,
    log_timestamp TIMESTAMP DEFAULT NOW()
);

CREATE TABLE alerts (
    id SERIAL PRIMARY KEY,
    log_id INTEGER REFERENCES logs(id) ON DELETE CASCADE,
    ip_address VARCHAR(50) NOT NULL,
    attack_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) DEFAULT 'Medium',
    detected_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE blacklist (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(50) UNIQUE NOT NULL,
    reason TEXT,
    blocked_at TIMESTAMP DEFAULT NOW(),
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE reports (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    report_type VARCHAR(50) NOT NULL,
    report_data JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX idx_logs_ip ON logs(ip_address);
CREATE INDEX idx_logs_timestamp ON logs(log_timestamp);
CREATE INDEX idx_alerts_ip ON alerts(ip_address);
CREATE INDEX idx_alerts_type ON alerts(attack_type);
CREATE INDEX idx_blacklist_ip ON blacklist(ip_address);

CREATE VIEW logs_view AS
SELECT * FROM logs ORDER BY id DESC;

CREATE VIEW alerts_view AS
SELECT * FROM alerts ORDER BY id DESC;

CREATE VIEW recent_attacks AS
SELECT a.id, a.ip_address, a.attack_type, a.severity, a.detected_at, l.request_url
FROM alerts a
JOIN logs l ON a.log_id = l.id
ORDER BY a.id DESC
LIMIT 50;
-- Создание таблиц (если еще не созданы)
-- ... (твой предыдущий код таблиц) ...

-- ВСТАВКА АДМИНА ПО УМОЛЧАНИЮ (Пароль: admin123)
-- Хеш SHA256 от 'admin123' -> 240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9
INSERT INTO users (username, password_hash, email, role)
VALUES ('admin', '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9', 'admin@saqshy.kz', 'admin')
ON CONFLICT (username) DO NOTHING;