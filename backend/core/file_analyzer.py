import hashlib
import magic
import ssdeep
import pefile
import struct
import math
from pathlib import Path
from typing import Dict, Any, Optional


class FileAnalyzer:
    def __init__(self):
        self.magic = magic.Magic(mime=True)
        self.magic_type = magic.Magic()
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Complete static analysis of a file"""
        path = Path(file_path)
        
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        result = {
            "hashes": self._calculate_hashes(file_path),
            "size": path.stat().st_size,
            "mime_type": self.magic.from_file(file_path),
            "magic_type": self.magic_type.from_file(file_path),
            "entropy": self._calculate_entropy(file_path),
            "metadata": {}
        }
        
        # File type specific analysis
        if result["mime_type"] == "application/x-dosexec" or file_path.endswith('.exe'):
            result["metadata"]["pe"] = self._analyze_pe(file_path)
        elif result["mime_type"] == "application/pdf":
            result["metadata"]["pdf"] = self._analyze_pdf(file_path)
        elif "microsoft" in result["magic_type"].lower():
            result["metadata"]["office"] = self._analyze_office(file_path)
        
        return result
    
    def _calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate multiple hash types"""
        hashes = {
            "md5": hashlib.md5(),
            "sha1": hashlib.sha1(),
            "sha256": hashlib.sha256()
        }
        
        with open(file_path, "rb") as f:
            while chunk := f.read(8192):
                for h in hashes.values():
                    h.update(chunk)
        
        result = {k: v.hexdigest() for k, v in hashes.items()}
        result["ssdeep"] = ssdeep.hash_from_file(file_path)
        return result
    
    def _calculate_entropy(self, file_path: str) -> float:
        """Calculate Shannon entropy"""
        with open(file_path, "rb") as f:
            data = f.read()
        
        if not data:
            return 0.0
        
        entropy = 0
        for x in range(256):
            p_x = float(data.count(bytes([x]))) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        
        return round(entropy, 2)
    
    def _analyze_pe(self, file_path: str) -> Dict[str, Any]:
        """Analyze PE (Windows executable) files"""
        try:
            pe = pefile.PE(file_path)
            
            analysis = {
                "is_dll": pe.is_dll(),
                "is_exe": pe.is_exe(),
                "timestamp": pe.FILE_HEADER.TimeDateStamp,
                "imphash": pe.get_imphash(),
                "compile_time": self._timestamp_to_str(pe.FILE_HEADER.TimeDateStamp),
                "sections": [],
                "imports": [],
                "exports": [],
                "resources": [],
                "tls": False,
                "high_entropy_sections": []
            }
            
            # Section analysis
            for section in pe.sections:
                section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                entropy = section.get_entropy()
                section_info = {
                    "name": section_name,
                    "virtual_address": hex(section.VirtualAddress),
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(entropy, 2)
                }
                analysis["sections"].append(section_info)
                
                if entropy > 7.0:
                    analysis["high_entropy_sections"].append(section_name)
            
            # Import analysis
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode('utf-8', errors='ignore')
                    functions = [imp.name.decode('utf-8', errors='ignore') if imp.name else str(imp.ordinal) 
                                for imp in entry.imports]
                    analysis["imports"].append({
                        "dll": dll,
                        "functions": functions[:50]  # Limit for size
                    })
            
            # Check for TLS callbacks (anti-debug)
            if hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
                analysis["tls"] = True
            
            # Check for resources
            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                analysis["resources"] = self._extract_resources(pe)
            
            pe.close()
            return analysis
            
        except Exception as e:
            return {"error": str(e)}
    
    def _analyze_pdf(self, file_path: str) -> Dict[str, Any]:
        """Basic PDF analysis"""
        analysis = {
            "javascript": False,
            "embedded_files": [],
            "urls": [],
            "suspicious_objects": []
        }
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                text_content = content.decode('utf-8', errors='ignore')
                
                # Check for JavaScript
                if b'/JavaScript' in content or b'/JS' in content:
                    analysis["javascript"] = True
                
                # Extract URLs
                import re
                urls = re.findall(r'https?://[^\s<>\"{}|\\^`\[\]]+', text_content)
                analysis["urls"] = list(set(urls))[:20]  # Limit and dedupe
                
                # Check for suspicious keywords
                suspicious = [b'/OpenAction', b'/Launch', b'/EmbeddedFile', 
                             b'/XFA', b'/AcroForm']
                for keyword in suspicious:
                    if keyword in content:
                        analysis["suspicious_objects"].append(keyword.decode('latin-1'))
                
        except Exception as e:
            analysis["error"] = str(e)
        
        return analysis
    
    def _analyze_office(self, file_path: str) -> Dict[str, Any]:
        """Analyze Office documents"""
        analysis = {
            "has_macros": False,
            "macro_count": 0,
            "embedded_objects": [],
            "external_links": [],
            "dde_links": []
        }
        
        try:
            # This is a simplified check - for production use oletools
            with open(file_path, 'rb') as f:
                content = f.read()
                
                # Check for macro indicators
                macro_indicators = [b'VBA', b'macros', b'Module', b'ThisDocument']
                for indicator in macro_indicators:
                    if indicator in content:
                        analysis["has_macros"] = True
                        analysis["macro_count"] += 1
                
                # Check for DDE
                if b'DDEAUTO' in content or b'DDE' in content:
                    analysis["dde_links"].append("DDEAUTO detected")
                
        except Exception as e:
            analysis["error"] = str(e)
        
        return analysis
    
    def _timestamp_to_str(self, timestamp: int) -> str:
        """Convert PE timestamp to readable string"""
        try:
            from datetime import datetime
            return datetime.utcfromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')
        except:
            return "Invalid timestamp"
    
    def _extract_resources(self, pe) -> list:
        """Extract resource information from PE"""
        resources = []
        try:
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                type_name = str(resource_type.id) if not resource_type.name else str(resource_type.name)
                resources.append({
                    "type": type_name,
                    "count": len(resource_type.directory.entries) if hasattr(resource_type, 'directory') else 0
                })
        except:
            pass
        return resources