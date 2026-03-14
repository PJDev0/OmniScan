from abc import ABC, abstractmethod
from typing import Dict, Any
from dataclasses import dataclass
from enum import Enum


class ScanCategory(Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    TIMEOUT = "timeout"
    ERROR = "error"
    UNSUPPORTED = "unsupported"


@dataclass
class ScanResult:
    engine_name: str
    category: ScanCategory
    result_name: str = ""
    confidence: float = 0.0
    details: Dict[str, Any] = None
    raw_output: str = ""
    scan_duration_ms: int = 0
    
    def to_dict(self):
        return {
            "engine_name": self.engine_name,
            "category": self.category.value,
            "result_name": self.result_name,
            "confidence": self.confidence,
            "details": self.details or {},
            "raw_output": self.raw_output,
            "scan_duration_ms": self.scan_duration_ms
        }


class BaseScanner(ABC):
    def __init__(self, name: str, version: str = "1.0"):
        self.name = name
        self.version = version
        self.enabled = True
    
    @abstractmethod
    def scan(self, file_path: str) -> ScanResult:
        """Perform scan and return result"""
        pass
    
    def is_enabled(self) -> bool:
        return self.enabled
    
    def disable(self):
        self.enabled = False
    
    def enable(self):
        self.enabled = True