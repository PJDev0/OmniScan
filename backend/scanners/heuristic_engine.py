import time
from pathlib import Path
from backend.scanners.base import BaseScanner, ScanResult, ScanCategory
from backend.core.file_analyzer import FileAnalyzer


class HeuristicScanner(BaseScanner):
    def __init__(self):
        super().__init__("Heuristics", "1.0")
        self.analyzer = FileAnalyzer()
        
        # Suspicious indicators
        self.suspicious_apis = [
            'VirtualAlloc', 'WriteProcessMemory', 'CreateRemoteThread',
            'NtUnmapViewOfSection', 'SetWindowsHookEx', 'GetAsyncKeyState',
            'InternetOpen', 'InternetConnect', 'HttpSendRequest',
            'CreateService', 'OpenSCManager', 'RegCreateKeyEx',
            'IsDebuggerPresent', 'CheckRemoteDebuggerPresent'
        ]
        
        self.suspicious_strings = [
            b'cmd.exe', b'powershell.exe', b'rundll32.exe', b'regsvr32.exe',
            b'http://', b'https://', b'smtp.', b'ftp.',
            b'bitcoin', b'monero', b'wallet', b'ransom', b'encrypt',
            b'VMware', b'VirtualBox', b'Sandboxie', b'Wireshark'
        ]
    
    def scan(self, file_path: str) -> ScanResult:
        start_time = time.time()
        score = 0
        indicators = []
        
        try:
            # Get file analysis
            analysis = self.analyzer.analyze(file_path)
            metadata = analysis.get("metadata", {})
            
            # Check entropy
            if analysis["entropy"] > 7.5:
                score += 30
                indicators.append(f"High file entropy: {analysis['entropy']}")
            elif analysis["entropy"] > 7.0:
                score += 15
                indicators.append(f"Elevated entropy: {analysis['entropy']}")
            
            # PE specific checks
            if "pe" in metadata:
                pe = metadata["pe"]
                
                # High entropy sections (packed/encrypted)
                if pe.get("high_entropy_sections"):
                    score += 20 * len(pe["high_entropy_sections"])
                    indicators.extend([f"Packed section: {s}" for s in pe["high_entropy_sections"]])
                
                # TLS callbacks
                if pe.get("tls"):
                    score += 25
                    indicators.append("TLS callback detected (anti-debug)")
                
                # Suspicious imports
                suspicious_imports = []
                for imp in pe.get("imports", []):
                    for func in imp.get("functions", []):
                        if any(api in func for api in self.suspicious_apis):
                            suspicious_imports.append(f"{imp['dll']}:{func}")
                
                if suspicious_imports:
                    score += min(30, 5 * len(suspicious_imports))
                    indicators.extend(suspicious_imports[:5])
                
                # Old compile time (common in malware)
                if pe.get("timestamp", 0) < 946684800:  # Before 2000
                    score += 10
                    indicators.append("Suspicious compile timestamp")
            
            # String analysis
            with open(file_path, 'rb') as f:
                content = f.read()
                
                # Check for suspicious strings
                for string in self.suspicious_strings:
                    if string in content:
                        score += 5
                        indicators.append(f"Suspicious string: {string.decode('utf-8', errors='ignore')}")
                
                # Check for base64 (possible obfuscation)
                import base64
                import re
                b64_pattern = re.compile(b'[A-Za-z0-9+/]{100,}={0,2}')
                if b64_pattern.search(content):
                    score += 10
                    indicators.append("Base64 encoded content detected")
            
            duration_ms = int((time.time() - start_time) * 1000)
            
            # Determine category based on score
            if score >= 60:
                category = ScanCategory.MALICIOUS
            elif score >= 30:
                category = ScanCategory.SUSPICIOUS
            else:
                category = ScanCategory.CLEAN
            
            return ScanResult(
                engine_name=self.name,
                category=category,
                result_name=f"Risk Score: {score}/100",
                confidence=min(score / 100, 0.95),
                details={
                    "score": score,
                    "indicators": indicators[:20],  # Limit indicators
                    "file_type": analysis["mime_type"]
                },
                scan_duration_ms=duration_ms
            )
            
        except Exception as e:
            return ScanResult(
                engine_name=self.name,
                category=ScanCategory.ERROR,
                result_name=str(e),
                scan_duration_ms=int((time.time() - start_time) * 1000)
            )