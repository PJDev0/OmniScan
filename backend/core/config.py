from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # App
    APP_NAME: str = "OmniScan"
    DEBUG: bool = False
    
    # Database
    DATABASE_URL: str = "postgresql://postgres:postgres@localhost:5432/omniscan"
    
    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    
    # MinIO / S3
    MINIO_ENDPOINT: str = "localhost:9000"
    MINIO_ACCESS_KEY: str = "minioadmin"
    MINIO_SECRET_KEY: str = "minioadmin"
    MINIO_BUCKET_NAME: str = "samples"
    MINIO_SECURE: bool = False
    
    # Security
    MAX_FILE_SIZE: int = 500 * 1024 * 1024  # 500MB
    ALLOWED_EXTENSIONS: set = {
        'exe', 'dll', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 
        'ppt', 'pptx', 'zip', 'rar', '7z', 'js', 'vbs', 
        'ps1', 'bat', 'cmd', 'sh', 'elf', 'apk', 'ipa'
    }
    
    # Scanning
    SCAN_TIMEOUT: int = 300  # 5 minutes
    SANDBOX_TIMEOUT: int = 120  # 2 minutes for dynamic analysis
    
    # Paths
    SAMPLES_DIR: str = "/app/samples"
    YARA_RULES_PATH: str = "/app/rules"
    
    class Config:
        env_file = ".env"


@lru_cache()
def get_settings() -> Settings:
    return Settings()