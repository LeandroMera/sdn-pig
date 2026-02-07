"""
FastAPI Application - Punto de entrada principal
"""

import asyncio
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import settings, get_settings
from .controller import get_controller, SDNController, setup_logging
from .models import (
    RuleCreate, RuleResponse, PacketInject, PacketDecision,
    TopologyResponse, FlowEntry, Statistics, WebSocketMessage
)
from .utils import format_bytes, format_duration


# Setup logging
logger = setup_logging(settings.LOG_LEVEL)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Gestión del ciclo de vida de la aplicación"""
    # Startup
    controller = get_controller()
    controller.running = True
    
    # Iniciar tarea de simulación en background
    if settings.SIMULATION_ENABLED:
        asyncio.create_task(controller.simulate_traffic())
        logger.info("Tarea de simulación iniciada")
    
    logger.info(f"SDN Controller iniciado en {settings.HOST}:{settings.PORT}")
    yield
    
    # Shutdown
    controller.running = False
    logger.info("SDN Controller detenido")


# Crear aplicación FastAPI
app = FastAPI(
    title="SDN Controller API",
    description="""
    API REST y WebSocket para controlador SDN con OpenFlow.
    
    ## Características
    * Gestión de reglas ACL (Allow/Block) con soporte CIDR
    * Visualización de topología de red en tiempo real
    * Estadísticas de tráfico y flujos
    * WebSocket para actualizaciones en vivo
    * Simulación de tráfico de red
    
    ## Endpoints principales
    * `/api/rules` - Gestión de reglas ACL
    * `/api/topology` - Topología de red
    * `/api/flows` - Tabla de flujos OpenFlow
    * `/api/statistics` - Estadísticas de tráfico
    * `/ws` - WebSocket para tiempo real
    """,
    version="2.0.0",
    lifespan=lifespan
)


# Configurar CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=settings.CORS_CREDENTIALS,
    allow_methods=settings.CORS_METHODS,
    allow_headers=settings.CORS_HEADERS,
)


# Dependency injection
async def get_controller_dep() -> SDNController:
    return get_controller()


# API Endpoints

@app.get("/", tags=["Status"])
async def root():
    """Estado del controlador"""
    return {
        "service": "SDN Controller API",
        "version": "2.0.0",
        "controller_id": settings.CONTROLLER_ID,
        "openflow_version": settings.OPENFLOW_VERSION,
        "status": "running",
        "simulation_enabled": settings.SIMULATION_ENABLED,
        "endpoints": {
            "documentation": "/docs",
            "topology": "/api/topology",
            "rules": "/api/rules",
            "flows": "/api/flows",
            "statistics": "/api/statistics",
            "websocket": "/ws"
        }
    }


@app.get("/api/topology", response_model=TopologyResponse, tags=["Topology"])
async def get_topology(controller: SDNController = Depends(get_controller_dep)):
    """
    Obtiene la topología de red actual incluyendo:
    - Nodos (switches, hosts, gateways, firewalls)
    - Links con ancho de banda y latencia
    - Estado de cada nodo
    """
    return controller.get_topology()


@app.get("/api/rules", response_model=List[RuleResponse], tags=["ACL Rules"])
async def list_rules(controller: SDNController = Depends(get_controller_dep)):
    """
    Lista todas las reglas ACL configuradas.
    Las reglas se evalúan por orden de prioridad (mayor primero).
    """
    return controller.get_rules()


@app.post("/api/rules", response_model=RuleResponse, tags=["ACL Rules"])
async def create_rule(
    rule: RuleCreate,
    controller: SDNController = Depends(get_controller_dep)
):
    """
    Crea una nueva regla ACL.
    
    - **ip_range**: IP única (192.168.1.1) o CIDR (10.0.0.0/24)
    - **action**: allow, block, o limit
    - **priority**: 0-65535 (mayor = evaluado primero)
    """
    new_rule = await controller.add_rule(
        ip_range=rule.ip_range,
        domain=rule.domain,
        action=rule.action,
        priority=rule.priority
    )
    return RuleResponse(**controller._rule_to_dict(new_rule))


@app.delete("/api/rules/{rule_id}", tags=["ACL Rules"])
async def delete_rule(
    rule_id: str,
    controller: SDNController = Depends(get_controller_dep)
):
    """Elimina una regla ACL permanentemente"""
    success = await controller.delete_rule(rule_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"Regla {rule_id} no encontrada")
    return {"message": "Regla eliminada exitosamente", "id": rule_id}


@app.patch("/api/rules/{rule_id}/toggle", response_model=RuleResponse, tags=["ACL Rules"])
async def toggle_rule(
    rule_id: str,
    controller: SDNController = Depends(get_controller_dep)
):
    """Activa o desactiva una regla ACL sin eliminarla"""
    rule = await controller.toggle_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Regla {rule_id} no encontrada")
    return RuleResponse(**controller._rule_to_dict(rule))


@app.get("/api/flows", response_model=List[FlowEntry], tags=["OpenFlow"])
async def list_flows(controller: SDNController = Depends(get_controller_dep)):
    """
    Obtiene los flujos activos en la tabla de flujos OpenFlow.
    Incluye timeouts y estadísticas de paquetes/bytes.
    """
    return controller.get_flows()


@app.get("/api/statistics", response_model=Statistics, tags=["Statistics"])
async def get_statistics(controller: SDNController = Depends(get_controller_dep)):
    """
    Estadísticas agregadas de tráfico de red:
    - Totales de paquetes (permitidos/bloqueados)
    - Distribución por protocolo
    - Top talkers (IPs con más tráfico)
    - IPs más bloqueadas
    """
    return controller.get_statistics()


@app.post("/api/packet/inject", response_model=PacketDecision, tags=["Testing"])
async def inject_packet(
    packet: PacketInject,
    controller: SDNController = Depends(get_controller_dep)
):
    """
    Inyecta un paquete manualmente para testing.
    Útil para verificar comportamiento de reglas ACL.
    """
    decision = controller.process_packet(packet)
    await controller.broadcast_event("manual_packet", decision.dict())
    logger.info(f"Paquete manual inyectado: {decision.action} {packet.src_ip}->{packet.dst_ip}")
    return decision


@app.get("/api/logs", tags=["Logging"])
async def get_logs(
    limit: int = 100,
    action: Optional[str] = None,
    controller: SDNController = Depends(get_controller_dep)
):
    """
    Obtiene historial de paquetes procesados.
    
    - **limit**: Cantidad de registros (default: 100, max: 1000)
    - **action**: Filtrar por allow/block
    """
    logs = controller.packet_history[-min(limit, 1000):]
    if action:
        logs = [l for l in logs if l["action"] == action]
    return {"logs": logs, "count": len(logs)}


# WebSocket Endpoint
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    WebSocket para actualizaciones en tiempo real.
    
    Eventos enviados:
    - `initial_state`: Estado completo al conectar
    - `packet_processed`: Cada paquete procesado
    - `rule_added`/`rule_deleted`/`rule_updated`: Cambios en reglas
    
    Comandos soportados (enviar JSON):
    - `{"action": "ping"}` - Heartbeat
    - `{"action": "get_stats"}` - Solicitar estadísticas
    """
    controller = get_controller()
    
    try:
        await controller.connect_client(websocket)
        
        while True:
            # Recibir comandos del cliente
            data = await websocket.receive_text()
            try:
                import json
                cmd = json.loads(data)
                
                if cmd.get("action") == "ping":
                    await websocket.send_json({
                        "type": "pong",
                        "timestamp": time.time()
                    })
                elif cmd.get("action") == "get_stats":
                    await websocket.send_json({
                        "type": "statistics",
                        "data": controller.get_statistics()
                    })
                elif cmd.get("action") == "get_flows":
                    await websocket.send_json({
                        "type": "flows",
                        "data": controller.get_flows()
                    })
                    
            except json.JSONDecodeError:
                await websocket.send_json({
                    "type": "error",
                    "message": "JSON inválido"
                })
                
    except WebSocketDisconnect:
        await controller.disconnect_client(websocket)
    except Exception as e:
        logger.error(f"Error en WebSocket: {e}")
        await controller.disconnect_client(websocket)


# Health check
@app.get("/health", tags=["Status"])
async def health_check():
    """Health check para monitoreo"""
    controller = get_controller()
    return {
        "status": "healthy",
        "controller_running": controller.running,
        "active_clients": len(controller.clients),
        "active_rules": len(controller.rules),
        "active_flows": len(controller.flows)
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.RELOAD,
        log_level=settings.LOG_LEVEL.lower()
    )