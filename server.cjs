// server.cjs — PhishBuster Backend (API-first, safe for Render)
// ----------------------------------------------------------------------------
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, 'a.env') });

const express = require('express');
const cors = require('cors');
const axios = require('axios');
const fs = require('fs');

const app = express();

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';

// Load VirusTotal key
const VT_API_KEY = process.env.VT_API_KEY;
if (!VT_API_KEY) {
  console.error('❌ VirusTotal API key not found. Set VT_API_KEY in environment.');
  process.exit(1);
}

// Middlewares
app.use(cors());
app.use(express.json());

// Simple request logger for debugging
app.use((req, res, next) => {
  console.log(`${new Date().toISOString()} → ${req.method} ${req.originalUrl}`);
  next();
});

// ---------------------------
// API ROUTES (define first)
// ---------------------------

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});

// POST /api/scan — submit URL to VirusTotal (returns analysis id)
app.post('/api/scan', async (req, res) => {
  try {
    const { url } = req.body;
    if (!url || typeof url !== 'string') {
      return res.status(400).json({ error: 'Missing or invalid url in request body' });
    }

    console.log(`🔍 Submitting URL to VirusTotal: ${url}`);

    // VirusTotal expects url form data
    const params = new URLSearchParams();
    params.append('url', url);

    const vtRes = await axios.post('https://www.virustotal.com/api/v3/urls', params.toString(), {
      headers: {
        'x-apikey': VT_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      timeout: 30000
    });

    const analysisId = vtRes?.data?.data?.id;
    if (!analysisId) {
      console.warn('⚠️  No analysis id returned from VirusTotal:', vtRes.data);
      return res.status(500).json({ error: 'No analysis id returned from VirusTotal' });
    }

    console.log(`✅ Scan submitted (analysis id: ${analysisId})`);
    return res.json({ data: { id: analysisId } });

  } catch (err) {
    console.error('❌ Error submitting scan:', err?.response?.data || err.message || err);
    const status = err?.response?.status || 500;
    const message = err?.response?.data?.error?.message || err.message || 'Failed to submit scan';
    return res.status(status).json({ error: message });
  }
});

// GET /api/analysis/:id — fetch analysis results from VirusTotal
app.get('/api/analysis/:id', async (req, res) => {
  try {
    const id = req.params.id;
    if (!id) return res.status(400).json({ error: 'Missing analysis id' });

    console.log(`🔎 Fetching analysis for id: ${id}`);
    const vtRes = await axios.get(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`, {
      headers: { 'x-apikey': VT_API_KEY },
      timeout: 20000
    });

    return res.json(vtRes.data);
  } catch (err) {
    console.error('❌ Error fetching analysis:', err?.response?.data || err.message || err);
    const status = err?.response?.status || 500;
    const message = err?.response?.data || err.message || 'Failed to fetch analysis';
    return res.status(status).json({ error: message });
  }
});

// ---------------------------
// Optional: Serve static frontend if present
// ---------------------------
const publicPath = path.join(__dirname, 'public');
if (fs.existsSync(publicPath)) {
  console.log(`📁 Serving static files from: ${publicPath}`);
  app.use(express.static(publicPath));

  // Fallback to index.html for root route (and for SPA behavior)
  app.get('/', (req, res) => {
    res.sendFile(path.join(publicPath, 'index.html'));
  });

  // optional fallback for SPA routes
  app.get('*', (req, res, next) => {
    // if request looks like an API call, skip
    if (req.path.startsWith('/api/') || req.path === '/health') return next();
    res.sendFile(path.join(publicPath, 'index.html'));
  });
} else {
  console.log('⚠️  No public folder found — static serving disabled.');
}

// ---------------------------
// Error handler (simple)
// ---------------------------
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ---------------------------
// Start server
// ---------------------------
app.listen(PORT, HOST, () => {
  console.log(`🚀 Server listening at http://${HOST}:${PORT}`);
});
