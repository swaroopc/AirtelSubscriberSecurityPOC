// APK Detection Pipeline Dashboard - JavaScript

class Dashboard {
    constructor() {
        this.ws = null;
        this.events = [];
        this.scans = [];
        this.stats = {
            totalEvents: 0,
            apkDetected: 0,
            completed: 0,
            failed: 0,
            avgRisk: 0
        };

        this.init();
    }

    async init() {
        console.log('Initializing APK Pipeline Dashboard...');

        // Load initial data
        await Promise.all([
            this.loadEvents(),
            this.loadScans()
        ]);

        // Connect WebSocket for real-time updates
        this.connectWebSocket();

        // Set up refresh interval
        setInterval(() => this.loadScans(), 10000);

        // Bind event handlers
        this.bindEvents();
    }

    bindEvents() {
        // Generate test event button
        document.getElementById('generateBtn')?.addEventListener('click', () => {
            this.generateTestEvent();
        });

        // Clear events button
        document.getElementById('clearBtn')?.addEventListener('click', () => {
            this.clearEvents();
        });

        // Refresh button
        document.getElementById('refreshBtn')?.addEventListener('click', () => {
            this.loadScans();
            this.showToast('Refreshed scan results', 'info');
        });
    }

    connectWebSocket() {
        const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${wsProtocol}//${window.location.host}/api/events/ws`;

        console.log('Connecting to WebSocket:', wsUrl);

        this.ws = new WebSocket(wsUrl);

        this.ws.onopen = () => {
            console.log('WebSocket connected');
            this.updateConnectionStatus(true);

            // Send periodic pings
            this.pingInterval = setInterval(() => {
                if (this.ws.readyState === WebSocket.OPEN) {
                    this.ws.send('ping');
                }
            }, 30000);
        };

        this.ws.onmessage = (event) => {
            const data = JSON.parse(event.data);
            if (data.type === 'event') {
                this.handleNewEvent(data.data);
            }
        };

        this.ws.onclose = () => {
            console.log('WebSocket disconnected');
            this.updateConnectionStatus(false);
            clearInterval(this.pingInterval);

            // Reconnect after delay
            setTimeout(() => this.connectWebSocket(), 5000);
        };

        this.ws.onerror = (error) => {
            console.error('WebSocket error:', error);
        };
    }

    updateConnectionStatus(connected) {
        const statusDot = document.getElementById('statusDot');
        const statusText = document.getElementById('statusText');

        if (connected) {
            statusDot?.classList.add('connected');
            if (statusText) statusText.textContent = 'Connected';
        } else {
            statusDot?.classList.remove('connected');
            if (statusText) statusText.textContent = 'Disconnected';
        }
    }

    handleNewEvent(event) {
        // Add to events array
        this.events.unshift(event);
        if (this.events.length > 100) {
            this.events.pop();
        }

        // Update stats
        this.stats.totalEvents++;
        if (event.fileType === 'APK') {
            this.stats.apkDetected++;
            this.showToast(`APK Detected: ${this.escapeHtml(event.fileName)}`, 'info');
        }

        // Update UI
        this.renderEvents();
        this.updateStats();

        // Reload scans if APK was detected
        if (event.fileType === 'APK') {
            setTimeout(() => this.loadScans(), 5000);
        }
    }

    async loadEvents() {
        try {
            const response = await fetch('/api/events?limit=50');
            const data = await response.json();

            this.events = data.events || [];
            this.stats.totalEvents = data.total || 0;
            this.stats.apkDetected = this.events.filter(e => e.fileType === 'APK').length;

            this.renderEvents();
            this.updateStats();
        } catch (error) {
            console.error('Failed to load events:', error);
        }
    }

    async loadScans() {
        try {
            const response = await fetch('/api/scans?limit=50');
            const data = await response.json();

            this.scans = data.scans || [];

            if (data.stats) {
                this.stats.completed = data.stats.completed || 0;
                this.stats.failed = data.stats.failed || 0;
                this.stats.avgRisk = data.stats.avgRiskScore || 0;
            }

            this.renderScans();
            this.updateStats();
        } catch (error) {
            console.error('Failed to load scans:', error);
        }
    }

    // Escape HTML to prevent XSS
    escapeHtml(text) {
        if (!text) return '';
        const div = document.createElement('div');
        div.textContent = text;
        return div.textContent;
    }

    renderEvents() {
        const container = document.getElementById('eventsList');
        if (!container) return;

        // Clear existing content
        container.replaceChildren();

        if (this.events.length === 0) {
            const emptyState = this.createEmptyState('No events yet. Events will appear here in real-time.');
            container.appendChild(emptyState);
            return;
        }

        this.events.forEach(event => {
            const item = this.createEventItem(event);
            container.appendChild(item);
        });
    }

    createEmptyState(message) {
        const div = document.createElement('div');
        div.className = 'empty-state';

        const iconDiv = document.createElement('div');
        iconDiv.className = 'icon';
        iconDiv.textContent = '📡';

        const p = document.createElement('p');
        p.textContent = message;

        div.appendChild(iconDiv);
        div.appendChild(p);
        return div;
    }

    createEventItem(event) {
        const isApk = event.fileType === 'APK';
        const time = this.formatTime(event.timestamp);

        const li = document.createElement('li');
        li.className = 'event-item';

        // Header
        const header = document.createElement('div');
        header.className = 'event-header';

        const typeSpan = document.createElement('span');
        typeSpan.className = `event-type ${isApk ? 'apk' : 'other'}`;
        typeSpan.textContent = isApk ? '📦 APK' : `📄 ${this.escapeHtml(event.fileType)}`;

        const timeSpan = document.createElement('span');
        timeSpan.className = 'event-time';
        timeSpan.textContent = time;

        header.appendChild(typeSpan);
        header.appendChild(timeSpan);

        // Details
        const details = document.createElement('div');
        details.className = 'event-details';

        const domainDiv = document.createElement('div');
        domainDiv.className = 'domain';
        domainDiv.textContent = event.destDomain || 'Unknown';
        details.appendChild(domainDiv);

        if (isApk) {
            const filenameDiv = document.createElement('div');
            filenameDiv.className = 'filename';
            filenameDiv.textContent = event.fileName;
            details.appendChild(filenameDiv);
        }

        const ipDiv = document.createElement('div');
        ipDiv.className = 'ip';
        ipDiv.textContent = `Source: ${event.srcIp || 'N/A'}`;
        details.appendChild(ipDiv);

        li.appendChild(header);
        li.appendChild(details);

        return li;
    }

    renderScans() {
        const container = document.getElementById('scansList');
        if (!container) return;

        // Clear existing content
        container.replaceChildren();

        if (this.scans.length === 0) {
            const emptyState = this.createEmptyState('No scan results yet. Results will appear after APK detection.');
            container.appendChild(emptyState);
            return;
        }

        this.scans.forEach(scan => {
            const item = this.createScanItem(scan);
            container.appendChild(item);
        });
    }

    createScanItem(scan) {
        const status = scan.status || 'UNKNOWN';
        const statusClass = status.toLowerCase();
        const riskScore = scan.riskScore || 0;
        const riskClass = this.getRiskClass(riskScore);
        const vulns = scan.vulnerabilities || {};

        const div = document.createElement('div');
        div.className = 'scan-item';
        div.addEventListener('click', () => this.showScanDetails(scan.scanId));

        // Header
        const header = document.createElement('div');
        header.className = 'scan-header';

        const appName = document.createElement('span');
        appName.className = 'app-name';
        appName.textContent = scan.appName || scan.fileName || 'Unknown App';

        const statusSpan = document.createElement('span');
        statusSpan.className = `scan-status ${statusClass}`;
        statusSpan.textContent = status;

        header.appendChild(appName);
        header.appendChild(statusSpan);

        // Meta
        const meta = document.createElement('div');
        meta.className = 'scan-meta';

        const riskDiv = document.createElement('div');
        riskDiv.className = `risk-score ${riskClass}`;
        riskDiv.textContent = 'Risk: ';
        const scoreSpan = document.createElement('span');
        scoreSpan.className = 'score';
        scoreSpan.textContent = riskScore.toFixed(1);
        riskDiv.appendChild(scoreSpan);

        const vulnCounts = document.createElement('div');
        vulnCounts.className = 'vuln-counts';

        if (vulns.critical) {
            const badge = document.createElement('span');
            badge.className = 'vuln-badge critical';
            badge.textContent = `${vulns.critical}C`;
            vulnCounts.appendChild(badge);
        }
        if (vulns.high) {
            const badge = document.createElement('span');
            badge.className = 'vuln-badge high';
            badge.textContent = `${vulns.high}H`;
            vulnCounts.appendChild(badge);
        }
        if (vulns.medium) {
            const badge = document.createElement('span');
            badge.className = 'vuln-badge medium';
            badge.textContent = `${vulns.medium}M`;
            vulnCounts.appendChild(badge);
        }
        if (vulns.low) {
            const badge = document.createElement('span');
            badge.className = 'vuln-badge low';
            badge.textContent = `${vulns.low}L`;
            vulnCounts.appendChild(badge);
        }

        meta.appendChild(riskDiv);
        meta.appendChild(vulnCounts);

        div.appendChild(header);
        div.appendChild(meta);

        return div;
    }

    updateStats() {
        document.getElementById('statEvents').textContent = this.stats.totalEvents;
        document.getElementById('statDetected').textContent = this.stats.apkDetected;
        document.getElementById('statCompleted').textContent = this.stats.completed;
        document.getElementById('statFailed').textContent = this.stats.failed;
        document.getElementById('statRisk').textContent = this.stats.avgRisk.toFixed(1);
    }

    getRiskClass(score) {
        if (score >= 8) return 'critical';
        if (score >= 5) return 'high';
        if (score >= 3) return 'medium';
        return 'low';
    }

    formatTime(timestamp) {
        if (!timestamp) return 'N/A';
        const date = new Date(timestamp);
        return date.toLocaleTimeString('en-US', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    }

    async generateTestEvent() {
        try {
            const response = await fetch('/api/events/generate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    fileName: `test-app-${Date.now()}.apk`,
                    destDomain: 'apkmirror.com',
                    destUrl: 'https://apkmirror.com/test/test-app.apk',
                    fileSize: 15000000
                })
            });

            const data = await response.json();

            if (data.success) {
                this.showToast('Test APK event generated!', 'success');
            } else {
                this.showToast('Failed to generate event', 'error');
            }
        } catch (error) {
            console.error('Failed to generate event:', error);
            this.showToast('Error generating event', 'error');
        }
    }

    async clearEvents() {
        try {
            await fetch('/api/events', { method: 'DELETE' });
            this.events = [];
            this.stats.totalEvents = 0;
            this.stats.apkDetected = 0;
            this.renderEvents();
            this.updateStats();
            this.showToast('Events cleared', 'success');
        } catch (error) {
            console.error('Failed to clear events:', error);
        }
    }

    showScanDetails(scanId) {
        // Could open a modal with full scan details
        console.log('Show details for scan:', scanId);
        window.open(`/api/scans/${encodeURIComponent(scanId)}`, '_blank');
    }

    showToast(message, type = 'info') {
        const container = document.getElementById('toastContainer');
        if (!container) return;

        const toast = document.createElement('div');
        toast.className = `toast ${type}`;

        const span = document.createElement('span');
        span.textContent = message;
        toast.appendChild(span);

        container.appendChild(toast);

        setTimeout(() => {
            toast.remove();
        }, 4000);
    }
}

// Initialize dashboard on load
let dashboard;
document.addEventListener('DOMContentLoaded', () => {
    dashboard = new Dashboard();
});
