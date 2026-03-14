import React from 'react';
import { BrowserRouter as Router, Routes, Route, Link } from 'react-router-dom';
import styled from 'styled-components';
import Scanner from './components/Scanner';
import Results from './components/Results';
import FileDetails from './components/FileDetails';

const AppContainer = styled.div`
  font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
  max-width: 1200px;
  margin: 0 auto;
  padding: 20px;
`;

const Header = styled.header`
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  color: white;
  padding: 30px;
  border-radius: 10px;
  margin-bottom: 30px;
  box-shadow: 0 4px 6px rgba(0,0,0,0.1);
`;

const Nav = styled.nav`
  margin-top: 20px;
  
  a {
    color: white;
    text-decoration: none;
    margin-right: 20px;
    padding: 8px 16px;
    border-radius: 4px;
    transition: background 0.3s;
    
    &:hover {
      background: rgba(255,255,255,0.2);
    }
  }
`;

function App() {
  return (
    <Router>
      <AppContainer>
        <Header>
          <h1>🔍 OmniScan</h1>
          <p>Multi-Engine Malware Analysis Platform</p>
          <Nav>
            <Link to="/">New Scan</Link>
            <Link to="/results">Recent Scans</Link>
          </Nav>
        </Header>
        
        <Routes>
          <Route path="/" element={<Scanner />} />
          <Route path="/results/:jobId" element={<Results />} />
          <Route path="/file/:fileId" element={<FileDetails />} />
          <Route path="/results" element={<div>Recent scans list coming soon...</div>} />
        </Routes>
      </AppContainer>
    </Router>
  );
}

export default App;