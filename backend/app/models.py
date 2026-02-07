"""
Modelos de datos Pydantic para la API SDN
"""

from typing import Dict, List, Optional, Any
from enum import Enum
from pydantic import BaseModel, Field, validator
from datetime import datetime


class ActionType(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    LIMIT = "limit"


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"


class RuleBase(BaseModel):
    ip_range: str = Field(..., description="IP única o CIDR (ej: 192.168.1.1 o 10.0.0.0/24)")
    domain: Optional[str] = Field(None, description="Nombre de dominio opcional")
    action: ActionType = ActionType.BLOCK
    priority: int = Field(1000, ge=0, le=65535, description="Prioridad (mayor = primero)")
    
    @validator('ip_range')
    def validate_ip_range(cls, v):
        import ipaddress
        try:
            if '/' in v:
                ipaddress.ip_network(v, strict=False)
            else:
                ipaddress.ip_address(v)
            return v
        except ValueError:
            raise ValueError(f'Dirección IP o CIDR inválida: {v}')


class RuleCreate(RuleBase):
    pass


class RuleResponse(RuleBase):
    id: str
    enabled: bool
    created_at: float
    packet_count: int = 0
    byte_count: int = 0
    
    class Config:
        from_attributes = True


class PacketBase(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    protocol: Protocol = Protocol.TCP
    size: int = Field(default=64, ge=64, le=9000)
    payload: Optional[str] = None
    
    @validator('src_ip', 'dst_ip')
    def validate_ip(cls, v):
        import ipaddress
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            raise ValueError(f'IP inválida: {v}')


class PacketInject(PacketBase):
    pass


class PacketDecision(BaseModel):
    action: ActionType
    rule_id: Optional[str]
    flow_id: str
    timestamp: float
    packet: Dict[str, Any]


class NetworkNode(BaseModel):
    id: str
    type: str  # 'switch', 'host', 'gateway', 'firewall'
    label: str
    x: float
    y: float
    status: str = "up"
    mac_address: str
    ip_address: Optional[str] = None
    connected_since: float


class NetworkLink(BaseModel):
    id: str
    source: str
    target: str
    bandwidth: float = 1000.0
    latency: float = 1.0
    utilization: float = 0.0


class TopologyResponse(BaseModel):
    nodes: List[NetworkNode]
    links: List[NetworkLink]


class FlowEntry(BaseModel):
    cookie: str
    src: str  # "ip:port"
    dst: str  # "ip:port"
    protocol: Protocol
    action: ActionType
    packets: int
    bytes: int
    duration: int  # segundos
    idle: int  # segundos desde último paquete


class Statistics(BaseModel):
    total_packets: int
    blocked_packets: int
    allowed_packets: int
    total_bytes: int
    active_flows: int
    protocol_distribution: Dict[str, int]
    top_talkers: List[Dict[str, Any]]
    blocked_ips: List[Dict[str, Any]]


class WebSocketMessage(BaseModel):
    type: str
    timestamp: float
    data: Dict[str, Any]