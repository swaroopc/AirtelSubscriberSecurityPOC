"""Kafka events API endpoints."""

import json
import logging
import os
import uuid
from datetime import datetime
from typing import List

from fastapi import APIRouter, HTTPException
from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import KafkaError
from pydantic import BaseModel

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/events", tags=["events"])

KAFKA_BROKER = os.getenv("KAFKA_BROKER", "kafka:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "firewall-logs")

# In-memory cache for recent events (for demo purposes)
recent_events: List[dict] = []
MAX_EVENTS = 100


class GenerateEventRequest(BaseModel):
    """Request to generate a test APK event."""
    fileName: str = "test-app.apk"
    destDomain: str = "apkmirror.com"
    destUrl: str = "https://apkmirror.com/test/test-app.apk"
    fileSize: int = 10000000


@router.get("")
async def get_recent_events(limit: int = 50):
    """Get recent Kafka events from cache."""
    return {
        "events": recent_events[:limit],
        "total": len(recent_events),
    }


@router.post("/generate")
async def generate_test_event(request: GenerateEventRequest):
    """Generate a test APK detection event and send to Kafka."""
    event = {
        "eventId": f"evt_{uuid.uuid4().hex[:12]}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "eventType": "FILE_DETECTED",
        "srcIp": "10.0.1.100",
        "srcPort": 54321,
        "destDomain": request.destDomain,
        "destUrl": request.destUrl,
        "destPort": 443,
        "protocol": "HTTPS",
        "fileType": "APK",
        "fileName": request.fileName,
        "fileSize": request.fileSize,
        "action": "DETECTED",
        "userAgent": "Manual-Test/1.0",
        "sessionId": f"sess_{uuid.uuid4().hex[:8]}",
    }

    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BROKER,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        )
        future = producer.send(KAFKA_TOPIC, value=event)
        future.get(timeout=10)
        producer.close()

        # Add to local cache
        recent_events.insert(0, event)
        if len(recent_events) > MAX_EVENTS:
            recent_events.pop()

        logger.info(f"Generated test event: {event['eventId']}")
        return {"success": True, "event": event}

    except KafkaError as e:
        logger.error(f"Failed to send test event: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to send event: {str(e)}")


@router.delete("")
async def clear_events():
    """Clear the events cache."""
    recent_events.clear()
    return {"success": True, "message": "Events cache cleared"}


def add_event_to_cache(event: dict):
    """Add an event to the in-memory cache (called from WebSocket consumer)."""
    recent_events.insert(0, event)
    if len(recent_events) > MAX_EVENTS:
        recent_events.pop()
