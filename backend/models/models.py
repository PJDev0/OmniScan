import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, DateTime, JSON, ForeignKey, Text, Boolean, Float
from sqlalchemy.dialects.postgresql import UUID, JSONB
from backend.core.database import Base


class File(Base):
    __tablename__ = "files"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sha256 = Column(String(64), unique=True, nullable=False, index=True)
    sha1 = Column(String(40))
    md5 = Column(String(32))
    ssdeep = Column(String(255))
    file_size = Column(Integer, nullable=False)
    mime_type = Column(String(100))
    magic_type = Column(String(200))
    first_seen = Column(DateTime(timezone=True), default=datetime.utcnow)
    last_scanned = Column(DateTime(timezone=True))
    file_location = Column(String(500))
    metadata = Column(JSONB, default={})
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    file_id = Column(UUID(as_uuid=True), ForeignKey("files.id", ondelete="CASCADE"))
    status = Column(String(20), default="pending")
    priority = Column(Integer, default=5)
    options = Column(JSONB, default={})
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)
    started_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))
    error_message = Column(Text)
    queue_name = Column(String(50), default="default")


class ScanResult(Base):
    __tablename__ = "scan_results"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_id = Column(UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"))
    engine_name = Column(String(50), nullable=False)
    engine_version = Column(String(50))
    category = Column(String(20), nullable=False)  # clean, suspicious, malicious, timeout, error
    result_name = Column(String(200))
    confidence = Column(Float)
    details = Column(JSONB, default={})
    raw_output = Column(Text)
    scan_duration_ms = Column(Integer)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)


class SandboxResult(Base):
    __tablename__ = "sandbox_results"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_id = Column(UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"))
    status = Column(String(20))
    duration_seconds = Column(Integer)
    environment = Column(String(50))
    screenshots = Column(JSONB, default=list)
    network_activity = Column(JSONB, default=list)
    file_activity = Column(JSONB, default=list)
    registry_activity = Column(JSONB, default=list)
    process_tree = Column(JSONB, default=list)
    memory_dumps = Column(JSONB, default=list)
    signatures = Column(JSONB, default=list)
    mitre_techniques = Column(JSONB, default=list)
    score = Column(Integer)
    report_json = Column(JSONB)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)