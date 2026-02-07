"""
Configuración del SDN Controller
"""

import os
from typing import List, Optional
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Servidor
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    DEBUG: bool = True
    RELOAD: bool = True
    
    # CORS
    CORS_ORIGINS: List[str] = ["*"]
    CORS_CREDENTIALS: bool = True
    CORS_METHODS: List[str] = ["*"]
    CORS_HEADERS: List[str] = ["*"]
    
    # SDN
    CONTROLLER_ID: str = "sdn-controller-01"
    OPENFLOW_VERSION: str = "1.5"
    DATAPATH_ID: str = "00:00:00:00:00:00:00:01"
    
    # Simulación
    SIMULATION_ENABLED: bool = True
    TRAFFIC_RATE: float = 2.0  # paquetes por segundo promedio
    MAX_HISTORY: int = 1000    # máximo de paquetes en historial
    
    # Seguridad
    SECRET_KEY: str = "change-this-in-production"
    API_KEY: Optional[str] = None
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()


def get_settings() -> Settings:
    return settings