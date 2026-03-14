import React, { useState, useCallback } from 'react';
import { useDropzone } from 'react-dropzone';
import styled from 'styled-components';
import axios from 'axios';

const DropzoneContainer = styled.div`
  border: 3px dashed #ccc;
  border-radius: 10px;
  padding: 60px;
  text-align: center;
  cursor: pointer;
  transition: all 0.3s;
  background: ${props => props.isDragActive ? '#f0f8ff' : '#fafafa'};
  border-color: ${props => props.isDragActive ? '#667eea' : '#ccc'};
  
  &:hover {
    border-color: #667eea;
  }
`;

const UploadButton = styled.button`
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  color: white;
  border: none;
  padding: 15px 40px;
  font-size: 16px;
  border-radius: 30px;
  cursor: pointer;
  margin-top: 20px;
  transition: transform 0.2s;
  
  &:hover {
    transform: translateY(-2px);
    box-shadow: 0 4px 12px rgba(102, 126, 234, 0.4);
  }
  
  &:disabled {
    opacity: 0.6;
    cursor: not-allowed;
    transform: none;
  }
`;

const ProgressBar = styled.div`
  width: 100%;
  height: 20px;
  background: #e0e0e0;
  border-radius: 10px;
  overflow: hidden;
  margin: 20px 0;
  
  div {
    height: 100%;
    background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
    transition: width 0.3s;
    width: ${props => props.progress}%;
  }
`;

const ResultCard = styled.div`
  background: white;
  border-radius: 10px;
  padding: 30px;
  margin-top: 30px;
  box-shadow: 0 2px 10px rgba(0,0,0,0.1);
  
  h2 {
    color: ${props => {
      if (props.verdict === 'malicious') return '#e74c3c';
      if (props.verdict === 'suspicious') return '#f39c12';
      return '#27ae60';
    }};
  }
`;

const EngineResult = styled.div`
  display: flex;
  justify-content: space-between;
  padding: 10px;
  margin: 5px 0;
  border-radius: 5px;
  background: ${props => {
    if (props.category === 'malicious') return '#fee';
    if (props.category === 'suspicious') return '#fff3cd';
    return '#d4edda';
  }};
  border-left: 4px solid ${props => {
    if (props.category === 'malicious') return '#e74c3c';
    if (props.category === 'suspicious') return '#f39c12';
    return '#27ae60';
  }};
`;

function Scanner() {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const onDrop = useCallback(acceptedFiles => {
    setFile(acceptedFiles[0]);
    setError(null);
  }, []);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    maxFiles: 1,
    maxSize: 500 * 1024 * 1024 // 500MB
  });

  const handleUpload = async () => {
    if (!file) return;
    
    setUploading(true);
    setProgress(0);
    
    const formData = new FormData();
    formData.append('file', file);
    
    try {
      // Upload file
      const response = await axios.post('/api/v1/scan', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
        onUploadProgress: (progressEvent) => {
          const percentCompleted = Math.round(
            (progressEvent.loaded * 100) / progressEvent.total
          );
          setProgress(percentCompleted);
        }
      });
      
      const { job_id } = response.data;
      
      // Poll for results
      pollJobStatus(job_id);
      
    } catch (err) {
      setError(err.response?.data?.detail || 'Upload failed');
      setUploading(false);
    }
  };

  const pollJobStatus = async (jobId) => {
    const checkStatus = async () => {
      try {
        const statusRes = await axios.get(`/api/v1/jobs/${jobId}`);
        
        if (statusRes.data.status === 'completed') {
          // Get full results
          const resultsRes = await axios.get(`/api/v1/results/${jobId}`);
          setResult(resultsRes.data);
          setUploading(false);
          setProgress(100);
        } else if (statusRes.data.status === 'failed') {
          setError('Scan failed');
          setUploading(false);
        } else {
          setProgress(statusRes.data.progress);
          setTimeout(checkStatus, 2000); // Poll every 2 seconds
        }
      } catch (err) {
        setError('Error checking status');
        setUploading(false);
      }
    };
    
    checkStatus();
  };

  return (
    <div>
      <DropzoneContainer {...getRootProps()} isDragActive={isDragActive}>
        <input {...getInputProps()} />
        {file ? (
          <div>
            <h3>📄 {file.name}</h3>
            <p>{(file.size / 1024 / 1024).toFixed(2)} MB</p>
          </div>
        ) : isDragActive ? (
          <p>Drop the file here...</p>
        ) : (
          <div>
            <h3>Drag & drop a file here</h3>
            <p>or click to select (max 500MB)</p>
          </div>
        )}
      </DropzoneContainer>

      {file && (
        <div style={{ textAlign: 'center', marginTop: '20px' }}>
          <UploadButton onClick={handleUpload} disabled={uploading}>
            {uploading ? 'Scanning...' : '🔍 Start Scan'}
          </UploadButton>
        </div>
      )}

      {uploading && (
        <div>
          <p>Uploading and analyzing...</p>
          <ProgressBar progress={progress}>
            <div />
          </ProgressBar>
        </div>
      )}

      {error && (
        <div style={{ color: '#e74c3c', marginTop: '20px', textAlign: 'center' }}>
          ❌ {error}
        </div>
      )}

      {result && (
        <ResultCard verdict={result.verdict}>
          <h2>
            {result.verdict === 'malicious' && '⚠️ Malicious'}
            {result.verdict === 'suspicious' && '🔍 Suspicious'}
            {result.verdict === 'clean' && '✅ Clean'}
            {' '}Detected
          </h2>
          
          <div style={{ margin: '20px 0' }}>
            <strong>Detection Ratio:</strong> {result.summary.malicious}/{result.summary.total_engines} engines
          </div>

          <h3>Engine Results:</h3>
          {result.results.map((engine, idx) => (
            <EngineResult key={idx} category={engine.category}>
              <span><strong>{engine.engine}</strong></span>
              <span>
                {engine.category === 'malicious' && `🚨 ${engine.result}`}
                {engine.category === 'suspicious' && `⚡ ${engine.result}`}
                {engine.category === 'clean' && '✓ Clean'}
              </span>
            </EngineResult>
          ))}

          <div style={{ marginTop: '20px', padding: '15px', background: '#f8f9fa', borderRadius: '5px' }}>
            <h4>File Information:</h4>
            <p><strong>SHA256:</strong> {result.file.sha256}</p>
            <p><strong>Size:</strong> {(result.file.size / 1024).toFixed(2)} KB</p>
            <p><strong>Type:</strong> {result.file.type}</p>
          </div>
        </ResultCard>
      )}
    </div>
  );
}

export default Scanner;