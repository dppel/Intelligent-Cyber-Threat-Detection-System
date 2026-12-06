import os
import sys
import logging
from logging.handlers import RotatingFileHandler
from dotenv import load_dotenv

# Load env variables
load_dotenv()

# Resolve logs directory path dynamically
ENV_LOGS_DIR = os.getenv("LOGS_DIR")
if ENV_LOGS_DIR:
    LOGS_DIR = os.path.abspath(ENV_LOGS_DIR)
else:
    LOGS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "logs"))

os.makedirs(LOGS_DIR, exist_ok=True)
LOG_FILE_PATH = os.path.join(LOGS_DIR, "cyber_threat_system.log")

# Determine log level
IS_PROD = os.getenv("ENV", "development").lower() == "production"
LOG_LEVEL = logging.INFO if IS_PROD else logging.DEBUG


class CyberFormatter(logging.Formatter):
    """Bespoke console log formatter adding ANSI colors for premium SOC visibility."""
    
    grey = "\x1b[38;20m"
    yellow = "\x1b[33;20m"
    red = "\x1b[31;20m"
    bold_red = "\x1b[31;1m"
    cyan = "\x1b[36;20m"
    green = "\x1b[32;20m"
    reset = "\x1b[0m"
    
    # Custom SOC-style prefix
    fmt_str = "%(asctime)s [SOC] %(levelname)-8s [%(name)s] %(message)s (%(filename)s:%(lineno)d)"

    FORMATS = {
        logging.DEBUG: grey + fmt_str + reset,
        logging.INFO: cyan + fmt_str + reset,
        logging.WARNING: yellow + fmt_str + reset,
        logging.ERROR: red + fmt_str + reset,
        logging.CRITICAL: bold_red + fmt_str + reset
    }

    def format(self, record):
        log_fmt = self.FORMATS.get(record.levelno)
        formatter = logging.Formatter(log_fmt, datefmt="%Y-%m-%d %H:%M:%S")
        return formatter.format(record)


def setup_production_logging():
    """
    Initializes global logging configurations. Sets up both stdout console outputs 
    and multi-backup rotating JSON-like log files under logs/ directory.
    """
    root_logger = logging.getLogger()
    root_logger.setLevel(LOG_LEVEL)

    # Clean existing default handlers to prevent duplicate print statements
    if root_logger.handlers:
        root_logger.handlers.clear()

    # 1. Stderr/Console Handler (with custom colorized formatting)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(CyberFormatter())
    console_handler.setLevel(LOG_LEVEL)
    root_logger.addHandler(console_handler)

    # 2. Rotating File Handler (persisting logs to CWD logs directory)
    file_handler = RotatingFileHandler(
        LOG_FILE_PATH,
        maxBytes=10 * 1024 * 1024,  # 10 MB per log file limit
        backupCount=5,               # Keeps up to 5 historical log files
        encoding="utf-8"
    )
    
    # Standardized flat-structured log files
    file_formatter = logging.Formatter(
        '{"timestamp": "%(asctime)s", "level": "%(levelname)s", "module": "%(name)s", "message": "%(message)s", "file": "%(filename)s", "line": %(lineno)d}',
        datefmt="%Y-%m-%dT%H:%M:%SZ"
    )
    file_handler.setFormatter(file_formatter)
    file_handler.setLevel(logging.INFO)  # Standard file logs persist INFO level and above
    root_logger.addHandler(file_handler)

    # Set specific libraries logs filters (prevent noise from SQLAlchemy or Uvicorn reload)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.error").setLevel(logging.INFO)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)  # Handled natively by custom middleware

    logging.info(f"Logging system successfully initialized in ENV={os.getenv('ENV', 'development')}.")
    logging.info(f"Persistent security logs writing to rotating file: '{LOG_FILE_PATH}'")

# Global logger instance for easy cross-module imports
logger = logging.getLogger("ThreatDetector")
