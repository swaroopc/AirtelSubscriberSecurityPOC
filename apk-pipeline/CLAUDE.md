# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

APK Pipeline is a containerized microservices system for detecting, downloading, and security-scanning Android APK files. It intercepts network traffic, identifies APK downloads, analyzes them with MobSF (Mobile Security Framework), and stores results for monitoring and SIEM integration.

## Development Commands

**Build and run the full stack:**
```bash
docker-compose build --no-cache
docker-compose up -d
```

**View logs:**
```bash
docker-compose logs -f                    # All services
docker-compose logs -f orchestrator       # Specific service
```

**Restart a single service:**
```bash
docker-compose restart orchestrator
```

**Tear down:**
```bash
docker-compose down
```

**Full deployment (creates dirs, validates AWS, builds, starts):**
```bash
./deploy.sh
```

## Architecture

```
Detection Layer              Processing Layer            Storage Layer
───────────────              ────────────────            ─────────────
mitmproxy ─────┐                                        ┌─── MinIO (APKs)
               ├──→ Kafka ──→ Orchestrator ─────────────┼─── PostgreSQL (results)
log-generator ─┘                    │                   └─── MobSF (scanning)
                                    │
                         ┌──────────┴──────────┐
                         ▼                     ▼
                    Dashboard             Splunk Forwarder
                    (FastAPI+WS)          (SIEM integration)
```

**Data flow:**
1. `mitmproxy/apk_detector.py` or `log-generator/generator.py` detects APK URLs → publishes to Kafka topic `firewall-logs`
2. `orchestrator/main.py` consumes events → downloads APK → checks hash dedup → uploads to MinIO → scans via MobSF API → stores in PostgreSQL
3. `dashboard/api/main.py` broadcasts results via WebSocket to UI
4. `splunk-forwarder/forwarder.py` streams events to Splunk HEC

## Key Modules

| Module | Purpose |
|--------|---------|
| `orchestrator/main.py` | Pipeline coordinator: download → upload → scan → store |
| `orchestrator/mobsf_scanner.py` | MobSF API client: upload APK, poll scan, extract vulnerabilities |
| `orchestrator/apk_downloader.py` | Downloads APKs via wget/curl, calculates SHA256 |
| `orchestrator/kafka_consumer.py` | Kafka consumer wrapper |
| `orchestrator/postgres_store.py` | PostgreSQL operations for scan results |
| `orchestrator/minio_uploader.py` | S3-compatible storage client |
| `mitmproxy/apk_detector.py` | Traffic interception: detects APK downloads by content-type/URL |
| `log-generator/generator.py` | Test event generator with real downloadable APK URLs |
| `dashboard/api/main.py` | FastAPI with WebSocket for real-time updates |
| `splunk-forwarder/forwarder.py` | Kafka → Splunk HEC with batching |

## Service Ports

- **80**: Emulator Dashboard (Nginx)
- **3001**: FastAPI Dashboard API
- **8000**: MobSF scanner
- **8001**: Splunk
- **9001**: MinIO Console
- **9092**: Kafka

## Configuration

Environment variables in `.env` (see `.env.example`):
- `MOBSF_URL` - MobSF API endpoint
- `KAFKA_BROKER`, `KAFKA_TOPIC` - Kafka connection
- `AWS_REGION`, `S3_BUCKET`, `DYNAMODB_TABLE` - AWS resources (production)
- `GENERATE_INTERVAL` - Log generator frequency (seconds)

## Database Schema

PostgreSQL table `scan_results` tracks: event metadata, APK info (hash, package name, version), storage location (MinIO path), MobSF results (security score, vulnerabilities by severity, permissions, trackers, malicious domains).

Status values: `PENDING`, `PROCESSING`, `COMPLETED`, `FAILED`

## Testing

The `log-generator` service creates test events using real, publicly-available APK URLs from F-Droid, GitHub releases, and APKPure. Events are published to Kafka at `GENERATE_INTERVAL` frequency (default 30s).

To generate events manually, restart the log-generator:
```bash
docker-compose restart log-generator
```
