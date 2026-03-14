import yara
import time
from pathlib import Path
from backend.scanners.base import BaseScanner, ScanResult, ScanCategory


class YaraScanner(BaseScanner):
    def __init__(self, rules_path: str = "/app/rules"):
        super().__init__("YARA", "4.3.1")
        self.rules_path = Path(rules_path)
        self.rules = None
        self._load_rules()
    
    def _load_rules(self):
        """Compile all YARA rules from directory"""
        try:
            if not self.rules_path.exists():
                print(f"YARA rules path not found: {self.rules_path}")
                self.disable()
                return
            
            rule_files = {}
            for rule_file in self.rules_path.rglob("*.yar"):
                try:
                    rule_files[str(rule_file)] = str(rule_file)
                except Exception as e:
                    print(f"Error loading {rule_file}: {e}")
            
            if rule_files:
                self.rules = yara.compile(filepaths=rule_files)
                print(f"Loaded {len(rule_files)} YARA rule files")
            else:
                print("No YARA rules found")
                self.disable()
                
        except Exception as e:
            print(f"YARA initialization error: {e}")
            self.disable()
    
    def scan(self, file_path: str) -> ScanResult:
        start_time = time.time()
        
        if not self.is_enabled() or not self.rules:
            return ScanResult(
                engine_name=self.name,
                category=ScanCategory.ERROR,
                result_name="Engine not available",
                scan_duration_ms=0
            )
        
        try:
            matches = self.rules.match(file_path)
            duration_ms = int((time.time() - start_time) * 1000)
            
            if matches:
                # Determine severity based on tags
                is_malicious = any(
                    tag in ['malware', 'trojan', 'ransomware', 'spyware', 'virus']
                    for match in matches
                    for tag in match.tags
                )
                
                category = ScanCategory.MALICIOUS if is_malicious else ScanCategory.SUSPICIOUS
                
                return ScanResult(
                    engine_name=self.name,
                    category=category,
                    result_name=matches[0].rule,
                    confidence=0.9 if is_malicious else 0.6,
                    details={
                        "matches": [
                            {
                                "rule": m.rule,
                                "tags": m.tags,
                                "strings": [{"offset": s[0], "identifier": s[1], "data": str(s[2])} 
                                          for s in m.strings[:10]]  # Limit strings
                            }
                            for m in matches
                        ],
                        "match_count": len(matches)
                    },
                    scan_duration_ms=duration_ms
                )
            else:
                return ScanResult(
                    engine_name=self.name,
                    category=ScanCategory.CLEAN,
                    scan_duration_ms=duration_ms
                )
                
        except Exception as e:
            return ScanResult(
                engine_name=self.name,
                category=ScanCategory.ERROR,
                result_name=str(e),
                scan_duration_ms=int((time.time() - start_time) * 1000)
            )