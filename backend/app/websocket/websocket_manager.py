# ==============================================================================
# ConnectionManager: Centralized WebSocket Routing & Concurrency Engine
# ==============================================================================

import asyncio
from typing import Dict, Set
from fastapi import WebSocket
from app.utils.logging_config import logger

class ConnectionManager:
    def __init__(self):
        # Maps channel name strings to sets of subscribed WebSocket connections
        self._subscriptions: Dict[str, Set[WebSocket]] = {
            "live": set(),       # Unified multiplexed stream
            "anomalies": set(),  # Flagged Isolation Forest outliers
            "threats": set(),    # High-risk target security hosts
            "analytics": set(),  # Dashboard aggregate telemetry deltas
        }
        # Safe concurrency lock for state modifications
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, channel: str):
        """
        Accepts a WebSocket handshake and registers the socket under a specific channel.
        """
        if channel not in self._subscriptions:
            logger.warning(f"[WS] Attempted to subscribe to invalid channel: '{channel}'")
            raise ValueError(f"Invalid channel: {channel}")

        await websocket.accept()
        async with self._lock:
            self._subscriptions[channel].add(websocket)
            
        logger.info(
            f"[WS] Client connected to '{channel}' channel. "
            f"Active connections: {len(self._subscriptions[channel])}"
        )

    async def disconnect(self, websocket: WebSocket, channel: str):
        """
        Deregisters a closed/disconnected socket from its channel.
        """
        if channel in self._subscriptions:
            async with self._lock:
                self._subscriptions[channel].discard(websocket)
            logger.info(
                f"[WS] Client disconnected from '{channel}' channel. "
                f"Remaining connections: {len(self._subscriptions[channel])}"
            )

    async def send_personal_message(self, message: dict, websocket: WebSocket):
        """
        Sends a single private JSON package to an individual client socket.
        """
        try:
            await websocket.send_json(message)
        except Exception as e:
            logger.error(f"[WS] Failed to send private package: {str(e)}")

    async def broadcast(self, message: dict, channel: str):
        """
        Broadcasts a JSON payload asynchronously to all subscribed clients in a channel.
        Uses asyncio.gather to execute concurrent writes without blocking.
        """
        if channel not in self._subscriptions:
            logger.warning(f"[WS] Attempted to broadcast to invalid channel: '{channel}'")
            return

        active_sockets = list(self._subscriptions[channel])
        if not active_sockets:
            return

        logger.debug(f"[WS] Broadcasting payload to '{channel}' channel ({len(active_sockets)} clients)")

        async def _safe_send(ws: WebSocket):
            try:
                await ws.send_json(message)
            except Exception:
                # Socket is likely broken, deregister cleanly
                await self.disconnect(ws, channel)

        # Run broadcasts concurrently to maintain latency under 5ms
        await asyncio.gather(*[_safe_send(ws) for ws in active_sockets], return_exceptions=True)

# Global singleton connection manager
ws_manager = ConnectionManager()
