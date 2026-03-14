import os
import time
from datetime import datetime
from celery import Celery
from sqlalchemy.orm import Session
from backend.core.config import get_settings
from backend.core.database import SessionLocal
from backend.core.file_analyzer import FileAnalyzer
from backend.scanners.yara_engine import YaraScanner
from backend.scanners.heuristic_engine import HeuristicScanner
from backend.models.models import File, ScanJob, ScanResult as ScanResultModel

settings = get_settings()

# Initialize Celery
celery_app = Celery(
    'omniscan',
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=['backend.core.tasks']
)

celery_app.conf.update(
    task_serializer='json',
    accept_content=['json'],
    result_serializer='json',
    timezone='UTC',
    enable_utc=True,
    task_track_started=True,
    task_time_limit=300,  # 5 minutes hard limit
    worker_prefetch_multiplier=1,
)


@celery_app.task(bind=True, max_retries=3)
def process_scan_job(self, job_id: str):
    """Main task to process a scan job"""
    db = SessionLocal()
    
    try:
        # Get job
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            raise Exception(f"Job {job_id} not found")
        
        # Update status
        job.status = "processing"
        job.started_at = datetime.utcnow()
        db.commit()
        
        # Get file
        file = db.query(File).filter(File.id == job.file_id).first()
        file_path = os.path.join(settings.SAMPLES_DIR, file.file_location)
        
        if not os.path.exists(file_path):
            raise Exception(f"File not found: {file_path}")
        
        # Initialize scanners
        scanners = [
            YaraScanner(),
            HeuristicScanner(),
            # Add more scanners here
        ]
        
        # Run all scanners
        results = []
        for scanner in scanners:
            if scanner.is_enabled():
                try:
                    result = scanner.scan(file_path)
                    results.append(result)
                    
                    # Save to database
                    db_result = ScanResultModel(
                        job_id=job_id,
                        engine_name=result.engine_name,
                        engine_version=scanner.version,
                        category=result.category.value,
                        result_name=result.result_name,
                        confidence=result.confidence,
                        details=result.details,
                        raw_output=result.raw_output,
                        scan_duration_ms=result.scan_duration_ms
                    )
                    db.add(db_result)
                    
                except Exception as e:
                    # Log error but continue with other scanners
                    print(f"Scanner {scanner.name} failed: {e}")
                    continue
        
        # Update job status
        job.status = "completed"
        job.completed_at = datetime.utcnow()
        db.commit()
        
        # Determine overall verdict
        malicious_count = sum(1 for r in results if r.category.value == "malicious")
        suspicious_count = sum(1 for r in results if r.category.value == "suspicious")
        
        return {
            "job_id": str(job_id),
            "status": "completed",
            "engines_scanned": len(results),
            "malicious_detections": malicious_count,
            "suspicious_detections": suspicious_count,
            "verdict": "malicious" if malicious_count > 0 else "suspicious" if suspicious_count > 0 else "clean"
        }
        
    except Exception as exc:
        job.status = "failed"
        job.error_message = str(exc)
        db.commit()
        
        # Retry with exponential backoff
        retry_count = self.request.retries
        if retry_count < 3:
            raise self.retry(exc=exc, countdown=2 ** retry_count)
        raise
        
    finally:
        db.close()


@celery_app.task
def cleanup_old_samples():
    """Periodic task to clean up old samples"""
    # Implementation for sample retention policy
    pass