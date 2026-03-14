import os
import uuid
import shutil
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, File, UploadFile, HTTPException, Depends, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from pydantic import BaseModel

from backend.core.config import get_settings
from backend.core.database import get_db, engine, Base
from backend.core.file_analyzer import FileAnalyzer
from backend.core.tasks import process_scan_job, celery_app
from backend.models.models import File, ScanJob, ScanResult, SandboxResult

# Create tables
Base.metadata.create_all(bind=engine)

settings = get_settings()
app = FastAPI(
    title="OmniScan API",
    description="Multi-engine file scanning platform",
    version="1.0.0"
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic models
class ScanRequest(BaseModel):
    priority: Optional[int] = 5
    sandbox: Optional[bool] = False
    force_rescan: Optional[bool] = False


class ScanResponse(BaseModel):
    job_id: str
    status: str
    estimated_time: str
    file_id: str
    
    class Config:
        from_attributes = True


class ScanResultResponse(BaseModel):
    engine_name: str
    category: str
    result_name: Optional[str]
    confidence: Optional[float]
    details: dict
    scan_duration_ms: int
    
    class Config:
        from_attributes = True


class FileInfoResponse(BaseModel):
    id: str
    sha256: str
    sha1: Optional[str]
    md5: Optional[str]
    file_size: int
    mime_type: Optional[str]
    first_seen: datetime
    last_scanned: Optional[datetime]
    
    class Config:
        from_attributes = True


class JobStatusResponse(BaseModel):
    job_id: str
    status: str
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    progress: int  # 0-100
    
    class Config:
        from_attributes = True


# Endpoints
@app.get("/")
async def root():
    return {
        "name": "OmniScan API",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "upload": "POST /api/v1/scan",
            "status": "GET /api/v1/jobs/{job_id}",
            "results": "GET /api/v1/results/{job_id}",
            "file_info": "GET /api/v1/files/{file_id}"
        }
    }


@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    options: ScanRequest = Depends(),
    db: Session = Depends(get_db)
):
    """
    Upload and scan a file through multiple engines
    """
    # Validate file size
    file.file.seek(0, 2)  # Seek to end
    file_size = file.file.tell()
    file.file.seek(0)  # Reset
    
    if file_size > settings.MAX_FILE_SIZE:
        raise HTTPException(413, f"File too large. Max size: {settings.MAX_FILE_SIZE} bytes")
    
    # Generate temporary ID
    temp_id = str(uuid.uuid4())
    temp_path = os.path.join("/tmp", temp_id)
    
    try:
        # Save file temporarily
        with open(temp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        # Analyze file
        analyzer = FileAnalyzer()
        analysis = analyzer.analyze(temp_path)
        hashes = analysis["hashes"]
        
        # Check if file already exists
        existing_file = db.query(File).filter(File.sha256 == hashes["sha256"]).first()
        
        if existing_file and not options.force_rescan:
            # Check for recent scan
            recent_job = db.query(ScanJob).filter(
                ScanJob.file_id == existing_file.id,
                ScanJob.status == "completed"
            ).order_by(ScanJob.completed_at.desc()).first()
            
            if recent_job and (datetime.utcnow() - recent_job.completed_at).days < 1:
                return {
                    "job_id": str(recent_job.id),
                    "status": "cached",
                    "estimated_time": "0s",
                    "file_id": str(existing_file.id)
                }
            
            file_record = existing_file
        else:
            # Move to permanent storage
            file_location = f"{hashes['sha256'][:2]}/{hashes['sha256'][2:4]}/{hashes['sha256']}"
            dest_path = os.path.join(settings.SAMPLES_DIR, file_location)
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            shutil.move(temp_path, dest_path)
            
            # Create file record
            file_record = File(
                sha256=hashes["sha256"],
                sha1=hashes["sha1"],
                md5=hashes["md5"],
                ssdeep=hashes["ssdeep"],
                file_size=file_size,
                mime_type=analysis["mime_type"],
                magic_type=analysis["magic_type"],
                file_location=file_location,
                metadata={
                    "entropy": analysis["entropy"],
                    "original_filename": file.filename
                }
            )
            db.add(file_record)
            db.commit()
            db.refresh(file_record)
        
        # Create scan job
        job = ScanJob(
            file_id=file_record.id,
            status="pending",
            priority=options.priority,
            options={
                "sandbox": options.sandbox,
                "filename": file.filename
            }
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        
        # Queue for processing
        process_scan_job.delay(str(job.id))
        
        return {
            "job_id": str(job.id),
            "status": "queued",
            "estimated_time": "30-60s",
            "file_id": str(file_record.id)
        }
        
    except Exception as e:
        # Cleanup
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise HTTPException(500, f"Scan failed: {str(e)}")


@app.get("/api/v1/jobs/{job_id}", response_model=JobStatusResponse)
async def get_job_status(job_id: str, db: Session = Depends(get_db)):
    """Get scan job status"""
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(404, "Job not found")
    
    # Calculate progress
    progress = 0
    if job.status == "pending":
        progress = 0
    elif job.status == "processing":
        progress = 50
    elif job.status == "completed":
        progress = 100
    
    return {
        "job_id": str(job.id),
        "status": job.status,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "completed_at": job.completed_at,
        "progress": progress
    }


@app.get("/api/v1/results/{job_id}")
async def get_scan_results(job_id: str, db: Session = Depends(get_db)):
    """Get detailed scan results for a job"""
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(404, "Job not found")
    
    file = db.query(File).filter(File.id == job.file_id).first()
    results = db.query(ScanResult).filter(ScanResult.job_id == job_id).all()
    
    # Calculate statistics
    categories = [r.category for r in results]
    malicious = categories.count("malicious")
    suspicious = categories.count("suspicious")
    clean = categories.count("clean")
    
    return {
        "job_id": job_id,
        "status": job.status,
        "file": {
            "id": str(file.id),
            "sha256": file.sha256,
            "size": file.file_size,
            "type": file.mime_type
        },
        "summary": {
            "total_engines": len(results),
            "malicious": malicious,
            "suspicious": suspicious,
            "clean": clean,
            "undetected": len(results) - malicious - suspicious - clean
        },
        "verdict": (
            "malicious" if malicious > 0 
            else "suspicious" if suspicious > 0 
            else "clean" if clean > 0 
            else "unknown"
        ),
        "scan_date": job.completed_at,
        "results": [
            {
                "engine": r.engine_name,
                "category": r.category,
                "result": r.result_name,
                "confidence": r.confidence,
                "details": r.details,
                "scan_time_ms": r.scan_duration_ms
            }
            for r in results
        ]
    }


@app.get("/api/v1/files/{file_id}")
async def get_file_info(file_id: str, db: Session = Depends(get_db)):
    """Get file information and scan history"""
    file = db.query(File).filter(File.id == file_id).first()
    if not file:
        raise HTTPException(404, "File not found")
    
    # Get scan history
    jobs = db.query(ScanJob).filter(ScanJob.file_id == file_id).order_by(ScanJob.created_at.desc()).all()
    
    return {
        "file": {
            "id": str(file.id),
            "hashes": {
                "md5": file.md5,
                "sha1": file.sha1,
                "sha256": file.sha256,
                "ssdeep": file.ssdeep
            },
            "size": file.file_size,
            "type": file.mime_type,
            "magic": file.magic_type,
            "first_seen": file.first_seen,
            "metadata": file.metadata
        },
        "scan_history": [
            {
                "job_id": str(j.id),
                "status": j.status,
                "date": j.created_at,
                "results_count": db.query(ScanResult).filter(ScanResult.job_id == j.id).count()
            }
            for j in jobs[:10]  # Last 10 scans
        ]
    }


@app.get("/api/v1/search")
async def search_files(
    hash: Optional[str] = Query(None, description="SHA256, SHA1, or MD5"),
    db: Session = Depends(get_db)
):
    """Search for files by hash"""
    if not hash:
        raise HTTPException(400, "Hash parameter required")
    
    # Try different hash types
    file = None
    if len(hash) == 64:
        file = db.query(File).filter(File.sha256 == hash).first()
    elif len(hash) == 40:
        file = db.query(File).filter(File.sha1 == hash).first()
    elif len(hash) == 32:
        file = db.query(File).filter(File.md5 == hash).first()
    
    if not file:
        raise HTTPException(404, "File not found")
    
    return {
        "found": True,
        "file_id": str(file.id),
        "last_scan": file.last_scanned
    }


# Health check
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow(),
        "version": "1.0.0"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)