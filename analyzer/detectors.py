

SIGNATURES = {
    "SQL Injection": [
        "'", "SELECT", "UNION", "OR 1=1", "DROP TABLE", "DELETE FROM", "INSERT INTO",
        "--", "/*", "*/", "xp_", "sp_", "exec(", "execute(",
        "' OR '", "admin'--", "' OR 'a'='a", "1' AND '1'='1",
        "CHAR(", "ASCII(", "SUBSTRING(", "CONCAT(", "information_schema",
        "mysql.user", "sysobjects", "syscolumns", "waitfor delay"
    ],
    "XSS Attack": [
        "<script>", "alert(", "onerror=", "javascript:", "onclick=",
        "<iframe", "onload=", "onmouseover=", "document.cookie",
        "<img src=", "<svg", "eval(", "<body", "<object",
        "fromCharCode", "<embed", "expression(", "vbscript:"
    ],
    "Path Traversal": [
        "../", "/etc/passwd", "C:\\Windows", "..\\", "/etc/shadow",
        "../../", ".././", "%2e%2e", "..%2f", "....//",
        "/etc/hosts", "/proc/", "boot.ini", "win.ini",
        "%252e%252e", "file://", "php://filter"
    ],
    "Command Injection": [
        ";ls", "|cat", "&whoami", "&&", ";rm",
        ";wget", ";curl", "|nc", ";bash", ";sh",
        "$(", "`", "/bin/", ";id", ";pwd",
        "| ls", "& dir", ";netstat", ";ping"
    ],
    "Directory Scanning": [
        ".php", ".asp", ".jsp", "admin/", "backup/",
        "config/", ".git/", ".env", "wp-admin/",
        "phpmyadmin", ".sql", ".bak", "test.php"
    ],
    "LDAP Injection": [
        "*)(&", "*)(|", "*()|", "admin*", "*)(uid=*"
    ],
    "XXE Injection": [
        "<!DOCTYPE", "<!ENTITY", "SYSTEM", "file://", "expect://"
    ],
    "Server Side Template Injection": [
        "{{", "}}", "${", "<%", "%>", "#{", "[[", "]]"
    ]
}


class AttackDetector:
    def __init__(self):
        self.signatures = SIGNATURES
        self.suspicious_agents = [
            "sqlmap", "nikto", "nmap", "masscan", "metasploit",
            "burp", "acunetix", "nessus", "w3af", "dirbuster",
            "gobuster", "wfuzz", "zap", "havij", "python-requests"
        ]

    def validate_log_data(self, log_data):
        if not log_data:
            return False
        if 'status' not in log_data or 'request' not in log_data:
            return False
        return True

    def check(self, log_data):
        if not self.validate_log_data(log_data):
            return None

        try:
            status = int(log_data['status'])
        except (ValueError, TypeError):
            return None

        request_text = log_data.get('request', '').upper()
        user_agent = log_data.get('user_agent', '').lower() if log_data.get('user_agent') else ''

        for agent in self.suspicious_agents:
            if agent in user_agent:
                return "Suspicious Scanner"
        if status == 401:
            if any(word in request_text for word in ["LOGIN", "ADMIN", "AUTH", "SIGNIN"]):
                return "Brute Force"

        if status == 403:
            return "Unauthorized Access"
        if status == 404:
            if any(ext in request_text for ext in [".PHP", ".ASP", ".JSP", "ADMIN", "BACKUP"]):
                return "Directory Scanning"
        for attack_name, bad_words in self.signatures.items():
            for word in bad_words:
                if word.upper() in request_text:
                    return attack_name
        if len(request_text) > 500:
            return "Buffer Overflow Attempt"

        if "///" in request_text or "\\\\\\" in request_text:
            return "Path Manipulation"

        if any(hidden in request_text for hidden in [".GIT", ".SVN", ".ENV", ".BAK", ".SQL"]):
            return "Information Disclosure Attempt"

        return None