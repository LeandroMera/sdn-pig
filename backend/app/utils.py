"""
Utilidades y helpers
"""

import logging
import time
from functools import wraps
from typing import Any, Callable
from datetime import datetime


def setup_logging(level: str = "INFO") -> logging.Logger:
    """Configura logging estructurado"""
    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('sdn_controller.log')
        ]
    )
    return logging.getLogger("sdn_controller")


def timer_decorator(func: Callable) -> Callable:
    """Decorador para medir tiempo de ejecución"""
    @wraps(func)
    async def wrapper(*args, **kwargs):
        start = time.time()
        result = await func(*args, **kwargs)
        elapsed = time.time() - start
        logger = logging.getLogger("sdn_controller")
        logger.debug(f"{func.__name__} tomó {elapsed:.3f}s")
        return result
    return wrapper


def format_bytes(size: int) -> str:
    """Convierte bytes a formato human readable"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024:
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} PB"


def format_duration(seconds: int) -> str:
    """Formatea duración en segundos a legible"""
    if seconds < 60:
        return f"{seconds}s"
    elif seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    else:
        hours = seconds // 3600
        mins = (seconds % 3600) // 60
        return f"{hours}h {mins}m"


def generate_mac() -> str:
    """Genera MAC address aleatoria"""
    import random
    return ":".join([f"{random.randint(0,255):02x}" for _ in range(6)])


def validate_cidr(cidr: str) -> bool:
    """Valida notación CIDR"""
    try:
        import ipaddress
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def timestamp_to_iso(timestamp: float) -> str:
    """Convierte timestamp a ISO format"""
    return datetime.fromtimestamp(timestamp).isoformat()