-- PostgreSQL schema for APK scan results

CREATE TABLE IF NOT EXISTS scan_results (
    scan_id VARCHAR(255) PRIMARY KEY,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    -- Source event info
    event_id VARCHAR(255),
    src_ip VARCHAR(50),
    dest_url TEXT,
    dest_domain VARCHAR(255),
    detected_at TIMESTAMP WITH TIME ZONE,

    -- APK info
    app_name VARCHAR(255),
    package_name VARCHAR(255),
    file_name VARCHAR(255),
    file_size BIGINT,
    file_hash VARCHAR(64),

    -- Storage info
    storage_bucket VARCHAR(255),
    storage_key TEXT,

    -- MobSF results
    risk_score DECIMAL(4,2),
    security_score INTEGER,
    vuln_critical INTEGER DEFAULT 0,
    vuln_high INTEGER DEFAULT 0,
    vuln_medium INTEGER DEFAULT 0,
    vuln_low INTEGER DEFAULT 0,

    -- Permissions
    dangerous_permissions TEXT[],
    total_permissions INTEGER DEFAULT 0,

    -- App metadata
    version VARCHAR(50),
    min_sdk VARCHAR(20),
    target_sdk VARCHAR(20),

    -- Status
    status VARCHAR(50) DEFAULT 'PENDING',
    error_message TEXT,
    failed_stage VARCHAR(50),
    completed_at TIMESTAMP WITH TIME ZONE
);

-- Index for faster queries
CREATE INDEX IF NOT EXISTS idx_scan_results_created_at ON scan_results(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_results_status ON scan_results(status);
CREATE INDEX IF NOT EXISTS idx_scan_results_app_name ON scan_results(app_name);

-- View for dashboard statistics
CREATE OR REPLACE VIEW scan_statistics AS
SELECT
    COUNT(*) as total_scans,
    COUNT(*) FILTER (WHERE status = 'COMPLETED') as completed,
    COUNT(*) FILTER (WHERE status = 'FAILED') as failed,
    COUNT(*) FILTER (WHERE status = 'PENDING' OR status = 'PROCESSING') as processing,
    COALESCE(AVG(risk_score) FILTER (WHERE status = 'COMPLETED'), 0) as avg_risk_score,
    COALESCE(SUM(vuln_critical), 0) as total_critical,
    COALESCE(SUM(vuln_high), 0) as total_high,
    COALESCE(SUM(vuln_medium), 0) as total_medium,
    COALESCE(SUM(vuln_low), 0) as total_low
FROM scan_results;
