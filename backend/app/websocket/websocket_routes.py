# ==============================================================================
# WebSocket Routes & Client Handshake Handlers
# ==============================================================================

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from app.websocket.websocket_manager import ws_manager
from app.utils.logging_config import logger

router = APIRouter(prefix="/ws", tags=["WebSockets"])

async def handle_websocket_connection(websocket: WebSocket, channel: str):
    """
    Core wrapper coordinating handshakes, keepalive pings, and disconnect cleanup.
    """
    await ws_manager.connect(websocket, channel)
    try:
        while True:
            # Keep connection alive by listening for message packets
            # (or simple pings from the client)
            data = await websocket.receive_text()
            # If client sends a ping request, respond with pong
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket, channel)
    except Exception as e:
        logger.error(f"[WS] Exception in '{channel}' WebSocket channel: {str(e)}")
        await ws_manager.disconnect(websocket, channel)

@router.websocket("/live")
async def ws_live_endpoint(websocket: WebSocket):
    """
    Unified real-time feed multiplexing all anomalies, threats, and KPI metric updates.
    """
    await handle_websocket_connection(websocket, "live")

@router.websocket("/anomalies")
async def ws_anomalies_endpoint(websocket: WebSocket):
    """
    Real-time feed streaming flagged ML anomaly outliers.
    """
    await handle_websocket_connection(websocket, "anomalies")

@router.websocket("/threats")
async def ws_threats_endpoint(websocket: WebSocket):
    """
    Real-time feed streaming calculated dynamic priority hosts.
    """
    await handle_websocket_connection(websocket, "threats")

@router.websocket("/analytics")
async def ws_analytics_endpoint(websocket: WebSocket):
    """
    Real-time feed streaming KPI aggregator updates.
    """
    await handle_websocket_connection(websocket, "analytics")
