"""
Controlador SDN Core - Lógica de negocio
"""

import asyncio
import time
import uuid
import random
from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass, field, asdict
from enum import Enum

import ipaddress

from .models import ActionType, Protocol, PacketBase, PacketDecision
from .config import settings
from .utils import setup_logging, generate_mac


logger = setup_logging(settings.LOG_LEVEL)


@dataclass
class ACLRuleInternal:
    """Representación interna de una regla ACL"""
    id: str
    ip_range: str
    domain: Optional[str]
    action: ActionType
    enabled: bool
    priority: int = 1000
    created_at: float = field(default_factory=time.time)
    packet_count: int = 0
    byte_count: int = 0
    
    def matches(self, ip: str) -> bool:
        """Verifica si una IP coincide con esta regla (soporta CIDR)"""
        try:
            if '/' not in self.ip_range:
                return ip == self.ip_range
            
            network = ipaddress.ip_network(self.ip_range, strict=False)
            return ipaddress.ip_address(ip) in network
        except ValueError:
            logger.error(f"Error validando IP {ip} contra rango {self.ip_range}")
            return False


@dataclass
class FlowEntryInternal:
    """Entrada de flujo OpenFlow"""
    cookie: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol
    action: ActionType
    packets: int = 0
    bytes: int = 0
    idle_timeout: int = 60
    hard_timeout: int = 300
    created_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)


@dataclass
class NetworkNodeInternal:
    """Nodo de la topología"""
    id: str
    type: str
    label: str
    x: float
    y: float
    status: str = "up"
    mac_address: str = field(default_factory=generate_mac)
    ip_address: Optional[str] = None
    connected_since: float = field(default_factory=time.time)


@dataclass
class NetworkLinkInternal:
    """Link entre nodos"""
    id: str
    source: str
    target: str
    bandwidth: float = 1000.0
    latency: float = 1.0
    utilization: float = 0.0


class SDNController:
    """
    Controlador SDN principal
    Gestiona reglas ACL, flujos, topología y estadísticas
    """
    
    def __init__(self):
        self.rules: Dict[str, ACLRuleInternal] = {}
        self.flows: Dict[str, FlowEntryInternal] = {}
        self.nodes: Dict[str, NetworkNodeInternal] = {}
        self.links: Dict[str, NetworkLinkInternal] = {}
        self.packet_history: List[Dict[str, Any]] = []
        self.stats = {
            "total_packets": 0,
            "blocked_packets": 0,
            "allowed_packets": 0,
            "total_bytes": 0,
            "active_flows": 0
        }
        self.clients: Set[Any] = set()  # WebSocket clients
        self.running = False
        self._lock = asyncio.Lock()
        
        self._init_topology()
        self._init_default_rules()
        logger.info("SDN Controller inicializado")
    
    def _init_topology(self):
        """Inicializa topología de red de demostración"""
        center_x, center_y = 400, 300
        
        self.nodes = {
            "switch": NetworkNodeInternal("switch", "switch", "OpenFlow Switch", center_x, center_y, ip_address="10.0.0.1"),
            "gateway": NetworkNodeInternal("gateway", "gateway", "Internet Gateway", center_x, center_y - 120, ip_address="203.0.113.1"),
            "host1": NetworkNodeInternal("host1", "host", "Host A", center_x - 150, center_y + 100, ip_address="192.168.1.10"),
            "host2": NetworkNodeInternal("host2", "host", "Host B", center_x + 150, center_y + 100, ip_address="192.168.1.11"),
            "host3": NetworkNodeInternal("host3", "host", "Web Server", center_x, center_y + 150, ip_address="192.168.1.100"),
            "firewall": NetworkNodeInternal("firewall", "firewall", "SDN Firewall", center_x + 80, center_y - 60, ip_address="10.0.0.254"),
        }
        
        self.links = {
            "l1": NetworkLinkInternal("l1", "gateway", "switch"),
            "l2": NetworkLinkInternal("l2", "switch", "host1", bandwidth=100),
            "l3": NetworkLinkInternal("l3", "switch", "host2", bandwidth=100),
            "l4": NetworkLinkInternal("l4", "switch", "host3", bandwidth=1000),
            "l5": NetworkLinkInternal("l5", "switch", "firewall"),
            "l6": NetworkLinkInternal("l6", "firewall", "gateway"),
        }
        
        logger.info(f"Topología inicializada: {len(self.nodes)} nodos, {len(self.links)} links")
    
    def _init_default_rules(self):
        """Crea reglas ACL por defecto"""
        defaults = [
            ACLRuleInternal(str(uuid.uuid4()), "192.168.1.100", "web-server", ActionType.ALLOW, True, 5000),
            ACLRuleInternal(str(uuid.uuid4()), "10.0.0.0/8", "internal-network", ActionType.ALLOW, True, 4000),
            ACLRuleInternal(str(uuid.uuid4()), "192.168.1.0/24", "local-subnet", ActionType.ALLOW, True, 3000),
        ]
        for rule in defaults:
            self.rules[rule.id] = rule
        logger.info(f"Reglas por defecto creadas: {len(defaults)}")
    
    async def add_rule(self, ip_range: str, domain: Optional[str], action: ActionType, priority: int = 1000) -> ACLRuleInternal:
        """Agrega nueva regla ACL"""
        async with self._lock:
            rule_id = str(uuid.uuid4())
            rule = ACLRuleInternal(
                id=rule_id,
                ip_range=ip_range,
                domain=domain,
                action=action,
                enabled=True,
                priority=priority
            )
            self.rules[rule_id] = rule
            logger.info(f"Regla agregada: {action} {ip_range} (ID: {rule_id})")
            await self.broadcast_event("rule_added", self._rule_to_dict(rule))
            return rule
    
    async def delete_rule(self, rule_id: str) -> bool:
        """Elimina regla ACL"""
        async with self._lock:
            if rule_id in self.rules:
                del self.rules[rule_id]
                logger.info(f"Regla eliminada: {rule_id}")
                await self.broadcast_event("rule_deleted", {"id": rule_id})
                return True
            return False
    
    async def toggle_rule(self, rule_id: str) -> Optional[ACLRuleInternal]:
        """Activa/desactiva regla"""
        async with self._lock:
            if rule_id in self.rules:
                self.rules[rule_id].enabled = not self.rules[rule_id].enabled
                status = "activada" if self.rules[rule_id].enabled else "desactivada"
                logger.info(f"Regla {rule_id} {status}")
                await self.broadcast_event("rule_updated", self._rule_to_dict(self.rules[rule_id]))
                return self.rules[rule_id]
            return None
    
    def process_packet(self, packet: PacketBase) -> PacketDecision:
        """
        Pipeline de procesamiento de paquetes SDN:
        1. Match contra reglas ACL (prioridad descendente)
        2. Crear/actualizar entrada de flujo
        3. Actualizar estadísticas
        """
        decision_data = {
            "action": ActionType.ALLOW,
            "rule_id": None,
            "flow_id": None,
            "timestamp": time.time(),
            "packet": packet.dict()
        }
        
        # 1. Evaluar reglas (ordenadas por prioridad)
        active_rules = [r for r in self.rules.values() if r.enabled]
        sorted_rules = sorted(active_rules, key=lambda x: x.priority, reverse=True)
        
        matched_rule = None
        for rule in sorted_rules:
            if rule.matches(packet.src_ip) or rule.matches(packet.dst_ip):
                matched_rule = rule
                decision_data["action"] = rule.action
                decision_data["rule_id"] = rule.id
                rule.packet_count += 1
                rule.byte_count += packet.size
                break
        
        # 2. Gestión de flujos (Flow Table)
        flow_key = f"{packet.src_ip}:{packet.src_port}-{packet.dst_ip}:{packet.dst_port}:{packet.protocol}"
        
        if flow_key in self.flows:
            flow = self.flows[flow_key]
            flow.packets += 1
            flow.bytes += packet.size
            flow.last_seen = time.time()
            # Actualizar acción si cambió la regla
            flow.action = decision_data["action"]
        else:
            flow = FlowEntryInternal(
                cookie=str(uuid.uuid4())[:8],
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                src_port=packet.src_port,
                dst_port=packet.dst_port,
                protocol=packet.protocol,
                action=decision_data["action"]
            )
            self.flows[flow_key] = flow
        
        decision_data["flow_id"] = flow.cookie
        
        # 3. Actualizar estadísticas globales
        self.stats["total_packets"] += 1
        self.stats["total_bytes"] += packet.size
        
        if decision_data["action"] == ActionType.BLOCK:
            self.stats["blocked_packets"] += 1
        else:
            self.stats["allowed_packets"] += 1
        
        self.stats["active_flows"] = len(self.flows)
        
        # 4. Guardar en historial
        self.packet_history.append(decision_data)
        if len(self.packet_history) > settings.MAX_HISTORY:
            self.packet_history.pop(0)
        
        return PacketDecision(**decision_data)
    
    async def simulate_traffic(self):
        """Generador de tráfico de fondo"""
        if not settings.SIMULATION_ENABLED:
            return
            
        sources = ["192.168.1.10", "192.168.1.11", "192.168.1.100"]
        destinations = ["203.0.113.1", "8.8.8.8", "1.1.1.1", "93.184.216.34", "192.168.1.100"]
        protocols = list(Protocol)
        
        logger.info("Simulación de tráfico iniciada")
        
        while self.running:
            try:
                # Generar paquete aleatorio
                src = random.choice(sources)
                dst = random.choice(destinations)
                
                packet = PacketBase(
                    src_ip=src,
                    dst_ip=dst,
                    src_port=random.randint(1024, 65535),
                    dst_port=random.choice([80, 443, 53, 22, 8080, 4433]),
                    protocol=random.choice(protocols),
                    size=random.randint(64, 1500)
                )
                
                decision = self.process_packet(packet)
                
                # Enviar a clientes WebSocket
                await self.broadcast_event("packet_processed", decision.dict())
                
                # Actualizar utilización de links
                for link in self.links.values():
                    variation = random.uniform(-10, 10)
                    link.utilization = max(0, min(100, link.utilization + variation))
                
                # Esperar antes del siguiente paquete
                await asyncio.sleep(random.expovariate(settings.TRAFFIC_RATE))
                
            except Exception as e:
                logger.error(f"Error en simulación: {e}")
                await asyncio.sleep(1)
    
    def get_topology(self) -> Dict[str, Any]:
        """Exporta topología para API"""
        return {
            "nodes": [asdict(n) for n in self.nodes.values()],
            "links": [asdict(l) for l in self.links.values()]
        }
    
    def get_rules(self) -> List[Dict[str, Any]]:
        """Exporta reglas para API"""
        return [self._rule_to_dict(r) for r in self.rules.values()]
    
    def _rule_to_dict(self, rule: ACLRuleInternal) -> Dict[str, Any]:
        """Convierte regla interna a dict serializable"""
        return {
            "id": rule.id,
            "ip_range": rule.ip_range,
            "domain": rule.domain,
            "action": rule.action,
            "enabled": rule.enabled,
            "priority": rule.priority,
            "created_at": rule.created_at,
            "packet_count": rule.packet_count,
            "byte_count": rule.byte_count
        }
    
    def get_flows(self) -> List[Dict[str, Any]]:
        """Obtiene flujos activos (limpia expirados)"""
        current_time = time.time()
        active_flows = []
        expired = []
        
        for key, flow in self.flows.items():
            idle_time = current_time - flow.last_seen
            
            if idle_time > flow.idle_timeout:
                expired.append(key)
            else:
                active_flows.append({
                    "cookie": flow.cookie,
                    "src": f"{flow.src_ip}:{flow.src_port}",
                    "dst": f"{flow.dst_ip}:{flow.dst_port}",
                    "protocol": flow.protocol,
                    "action": flow.action,
                    "packets": flow.packets,
                    "bytes": flow.bytes,
                    "duration": int(current_time - flow.created_at),
                    "idle": int(idle_time)
                })
        
        # Limpiar flujos expirados
        for key in expired:
            del self.flows[key]
        
        return active_flows
    
    def get_statistics(self) -> Dict[str, Any]:
        """Calcula estadísticas agregadas"""
        # Distribución por protocolo (últimos 100 paquetes)
        proto_dist = {}
        for decision in self.packet_history[-100:]:
            proto = decision["packet"]["protocol"]
            proto_dist[proto] = proto_dist.get(proto, 0) + 1
        
        # Top talkers (por bytes)
        ip_stats = {}
        for decision in self.packet_history[-1000:]:
            src = decision["packet"]["src_ip"]
            size = decision["packet"]["size"]
            ip_stats[src] = ip_stats.get(src, 0) + size
        
        top_talkers = [
            {"ip": k, "bytes": v} 
            for k, v in sorted(ip_stats.items(), key=lambda x: x[1], reverse=True)[:5]
        ]
        
        # IPs más bloqueadas
        blocked_stats = {}
        for decision in self.packet_history:
            if decision["action"] == ActionType.BLOCK:
                ip = decision["packet"]["src_ip"]
                blocked_stats[ip] = blocked_stats.get(ip, 0) + 1
        
        blocked_ips = [
            {"ip": k, "count": v}
            for k, v in sorted(blocked_stats.items(), key=lambda x: x[1], reverse=True)[:5]
        ]
        
        return {
            "general": self.stats.copy(),
            "protocol_distribution": proto_dist,
            "top_talkers": top_talkers,
            "blocked_ips": blocked_ips
        }
    
    async def connect_client(self, websocket: Any):
        """Registra nuevo cliente WebSocket"""
        await websocket.accept()
        self.clients.add(websocket)
        logger.info(f"Cliente WebSocket conectado. Total: {len(self.clients)}")
        
        # Enviar estado inicial
        await websocket.send_json({
            "type": "initial_state",
            "timestamp": time.time(),
            "data": {
                "topology": self.get_topology(),
                "rules": self.get_rules(),
                "stats": self.get_statistics()
            }
        })
    
    async def disconnect_client(self, websocket: Any):
        """Elimina cliente WebSocket"""
        self.clients.discard(websocket)
        logger.info(f"Cliente WebSocket desconectado. Total: {len(self.clients)}")
    
    async def broadcast_event(self, event_type: str, data: Dict[str, Any]):
        """Envía evento a todos los clientes conectados"""
        if not self.clients:
            return
            
        message = {
            "type": event_type,
            "timestamp": time.time(),
            "data": data
        }
        
        # Enviar a todos los clientes
        disconnected = set()
        for client in self.clients:
            try:
                await client.send_json(message)
            except Exception as e:
                logger.debug(f"Error enviando a cliente: {e}")
                disconnected.add(client)
        
        # Limpiar desconectados
        self.clients -= disconnected


# Singleton del controlador
_controller_instance: Optional[SDNController] = None


def get_controller() -> SDNController:
    """Obtiene instancia singleton del controlador"""
    global _controller_instance
    if _controller_instance is None:
        _controller_instance = SDNController()
    return _controller_instance