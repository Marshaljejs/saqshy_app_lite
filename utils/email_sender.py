import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

EMAIL_CONFIG = {
    'smtp_server': 'smtp.gmail.com',
    'smtp_port': 587,
    'sender_email': 'aitu37628@gmail.com',
    'sender_password': 'wnapkbuquwlswjlj'
}


def send_alert_email(recipient_email, attack_type, ip_address, severity):
    if not recipient_email or not EMAIL_CONFIG['sender_email']:
        return False

    try:
        message = MIMEMultipart("alternative")
        message["Subject"] = f"SAQSHY ALERT: {attack_type} detected"
        message["From"] = EMAIL_CONFIG['sender_email']
        message["To"] = recipient_email

        html = f"""
        <html>
        <body style="font-family: Arial, sans-serif; background-color: #f4f4f4; padding: 20px;">
            <div style="background-color: white; padding: 20px; border-radius: 10px; max-width: 600px; margin: auto;">
                <h2 style="color: #ef4444;">⚠️ Security Alert</h2>
                <p><strong>Attack Type:</strong> {attack_type}</p>
                <p><strong>IP Address:</strong> {ip_address}</p>
                <p><strong>Severity:</strong> <span style="color: {'#ef4444' if severity == 'High' else '#f59e0b'};">{severity}</span></p>
                <p><strong>Time:</strong> Just now</p>
                <hr>
                <p style="color: #666;">This is an automated alert from SAQSHY Monitoring System</p>
            </div>
        </body>
        </html>
        """

        part = MIMEText(html, "html")
        message.attach(part)

        with smtplib.SMTP(EMAIL_CONFIG['smtp_server'], EMAIL_CONFIG['smtp_port']) as server:
            server.starttls()
            server.login(EMAIL_CONFIG['sender_email'], EMAIL_CONFIG['sender_password'])
            server.sendmail(EMAIL_CONFIG['sender_email'], recipient_email, message.as_string())

        return True
    except Exception as e:
        print(f"Email error: {e}")
        return False