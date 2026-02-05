"""Dashboard API - FastAPI application."""

import asyncio
import json
import logging
import os
import sys
from contextlib import asynccontextmanager
from typing import List

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from kafka import KafkaConsumer
from kafka.errors import KafkaError

from api.routes import events, scans

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

# Kafka config
KAFKA_BROKER = os.getenv("KAFKA_BROKER", "kafka:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "firewall-logs")

# WebSocket connections for real-time updates
active_connections: List[WebSocket] = []


async def kafka_consumer_task():
    """Background task to consume Kafka events and broadcast to WebSockets."""
    logger.info("Starting Kafka consumer for WebSocket broadcast")

    while True:
        try:
            consumer = KafkaConsumer(
                KAFKA_TOPIC,
                bootstrap_servers=KAFKA_BROKER,
                group_id="dashboard-websocket-group",
                auto_offset_reset="latest",
                value_deserializer=lambda m: json.loads(m.decode("utf-8")),
                consumer_timeout_ms=1000,
            )
            logger.info("Kafka consumer connected for WebSocket")

            while True:
                for message in consumer:
                    event = message.value

                    # Add to events cache
                    events.add_event_to_cache(event)

                    # Broadcast to WebSocket clients
                    if active_connections:
                        await broadcast_event(event)

                await asyncio.sleep(0.1)

        except KafkaError as e:
            logger.warning(f"Kafka consumer error: {e}, reconnecting...")
            await asyncio.sleep(5)
        except Exception as e:
            logger.error(f"Unexpected error in Kafka consumer: {e}")
            await asyncio.sleep(5)


async def broadcast_event(event: dict):
    """Broadcast event to all WebSocket connections."""
    disconnected = []

    for connection in active_connections:
        try:
            await connection.send_json({"type": "event", "data": event})
        except Exception:
            disconnected.append(connection)

    # Remove disconnected clients
    for conn in disconnected:
        active_connections.remove(conn)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    # Start Kafka consumer task
    task = asyncio.create_task(kafka_consumer_task())
    logger.info("Dashboard API started")
    yield
    task.cancel()
    logger.info("Dashboard API shutdown")


# Create FastAPI app
app = FastAPI(
    title="APK Detection Pipeline Dashboard",
    description="Real-time dashboard for APK detection and scanning pipeline",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(events.router, prefix="/api")
app.include_router(scans.router, prefix="/api")


@app.get("/api/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "dashboard-api"}


@app.websocket("/api/events/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time event streaming."""
    await websocket.accept()
    active_connections.append(websocket)
    logger.info(f"WebSocket client connected. Total: {len(active_connections)}")

    try:
        while True:
            # Keep connection alive, wait for messages (ping/pong)
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        active_connections.remove(websocket)
        logger.info(f"WebSocket client disconnected. Total: {len(active_connections)}")


# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
async def serve_dashboard():
    """Serve the dashboard HTML."""
    return FileResponse("static/index.html")
