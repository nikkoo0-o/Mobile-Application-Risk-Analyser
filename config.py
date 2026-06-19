# Configuration file for Flask application

# Flask settings
DEBUG = True
SECRET_KEY = 'your-secret-key-here-change-in-production'

# Upload settings
UPLOAD_FOLDER = 'uploads'
MAX_CONTENT_LENGTH = 200 * 1024 * 1024  # 200MB max file size
ALLOWED_EXTENSIONS = {'apk'}

# Security settings
SESSION_COOKIE_SECURE = False  # Set to True in production with HTTPS
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'

# Risk classification thresholds
RISK_THRESHOLDS = {
    'high': 3,          # Number of dangerous permissions for high risk
    'medium': 1,        # Number of dangerous permissions for medium risk
    'low': 0            # Number of dangerous permissions for low risk
}

# Scoring weights
SCORE_WEIGHTS = {
    'dangerous': 25,    # Points per dangerous permission
    'moderate': 10,     # Points per moderate permission
    'safe': 2           # Points per safe permission
}
