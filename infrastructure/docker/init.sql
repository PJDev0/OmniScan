-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Files table (immutable facts about files)
CREATE TABLE files (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    sha256 VARCHAR(64) UNIQUE NOT NULL,
    sha1 VARCHAR(40),
    md5 VARCHAR(32),
    ssdeep VARCHAR(255),
    file_size BIGINT NOT NULL,
    mime_type VARCHAR(100),
    magic_type VARCHAR(200),
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_scanned TIMESTAMP WITH TIME ZONE,
    file_location VARCHAR(500),
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Create indexes for fast hash lookups
CREATE INDEX idx_files_sha256 ON files(sha256);
CREATE INDEX idx_files_md5 ON files(md5);
CREATE INDEX idx_files_sha1 ON files(sha1);

-- Scan jobs table
CREATE TABLE scan_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    file_id UUID REFERENCES files(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'pending', -- pending, processing, completed, failed, cancelled
    priority INTEGER DEFAULT 5, -- 1-10, lower is higher priority
    options JSONB DEFAULT '{}', -- scan options
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    queue_name VARCHAR(50) DEFAULT 'default'
);

CREATE INDEX idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX idx_scan_jobs_file_id ON scan_jobs(file_id);
CREATE INDEX idx_scan_jobs_created_at ON scan_jobs(created_at);

-- Scan results (per-engine results)
CREATE TABLE scan_results (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    job_id UUID REFERENCES scan_jobs(id) ON DELETE CASCADE,
    engine_name VARCHAR(50) NOT NULL,
    engine_version VARCHAR(50),
    category VARCHAR(20) NOT NULL, -- clean, suspicious, malicious, timeout, error, unsupported
    result_name VARCHAR(200), -- specific detection name
    confidence FLOAT, -- 0.0 to 1.0
    details JSONB DEFAULT '{}',
    raw_output TEXT,
    scan_duration_ms INTEGER,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_scan_results_job_id ON scan_results(job_id);
CREATE INDEX idx_scan_results_engine ON scan_results(engine_name);
CREATE INDEX idx_scan_results_category ON scan_results(category);

-- Sandbox analysis results
CREATE TABLE sandbox_results (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    job_id UUID REFERENCES scan_jobs(id) ON DELETE CASCADE,
    status VARCHAR(20), -- running, completed, failed, timeout
    duration_seconds INTEGER,
    environment VARCHAR(50), -- win10, win7, ubuntu2004, etc.
    screenshots JSONB DEFAULT '[]',
    network_activity JSONB DEFAULT '[]',
    file_activity JSONB DEFAULT '[]',
    registry_activity JSONB DEFAULT '[]',
    process_tree JSONB DEFAULT '[]',
    memory_dumps JSONB DEFAULT '[]',
    signatures JSONB DEFAULT '[]',
    mitre_techniques JSONB DEFAULT '[]',
    score INTEGER, -- 0-100 malicious score
    report_json JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- API Keys for user management
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    key_hash VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(100),
    user_id VARCHAR(100), -- link to your user system
    permissions JSONB DEFAULT '["scan:read", "scan:write"]',
    rate_limit INTEGER DEFAULT 100, -- requests per hour
    is_active BOOLEAN DEFAULT true,
    last_used_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    expires_at TIMESTAMP WITH TIME ZONE
);

-- Scan statistics for monitoring
CREATE TABLE scan_statistics (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    date DATE NOT NULL DEFAULT CURRENT_DATE,
    total_scans INTEGER DEFAULT 0,
    completed_scans INTEGER DEFAULT 0,
    failed_scans INTEGER DEFAULT 0,
    avg_scan_time_ms INTEGER,
    engine_breakdown JSONB DEFAULT '{}',
    UNIQUE(date)
);

-- Create function to update last_scanned
CREATE OR REPLACE FUNCTION update_last_scanned()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE files SET last_scanned = NOW() WHERE id = NEW.file_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_last_scanned
AFTER UPDATE OF status ON scan_jobs
FOR EACH ROW
WHEN (NEW.status = 'completed')
EXECUTE FUNCTION update_last_scanned();