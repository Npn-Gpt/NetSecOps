import asyncio
import json
import logging
import websockets
from datetime import datetime
from typing import Set, Dict, Any

class WebSocketServer:
    def __init__(self):
        self.clients: Set[websockets.WebSocketServerProtocol] = set()
        self.logger = logging.getLogger(__name__)
        self.server = None
        self.is_running = False

    async def register(self, websocket: websockets.WebSocketServerProtocol):
        """Register a new WebSocket client"""
        self.clients.add(websocket)
        try:
            await websocket.wait_closed()
        finally:
            self.clients.remove(websocket)

    async def broadcast_message(self, message: Dict[str, Any]):
        """Broadcast a message to all connected clients"""
        if not self.clients:
            return
        
        try:
            message_str = json.dumps(message)
            websockets.broadcast(self.clients, message_str)
        except Exception as e:
            self.logger.error(f"Error broadcasting message: {str(e)}")

    async def start_server(self, host: str = 'localhost', port: int = 8765):
        """Start the WebSocket server"""
        async def handler(websocket):
            await self.register(websocket)

        try:
            self.server = await websockets.serve(handler, host, port)
            self.is_running = True
            self.logger.info(f"WebSocket server started on ws://{host}:{port}")
            await self.server.wait_closed()
        except Exception as e:
            self.logger.error(f"Error starting WebSocket server: {str(e)}")
            self.is_running = False
            raise

    async def stop_server(self):
        """Stop the WebSocket server"""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.is_running = False
            self.logger.info("WebSocket server stopped")