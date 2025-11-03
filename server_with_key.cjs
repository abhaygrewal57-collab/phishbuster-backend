const path = require('path');
const express = require('express');
const cors = require('cors');
const axios = require('axios');

const app = express();
const PORT = process.env.PORT || 3000;

// securely-inserted key should already be present in this file
// make sure sed replacement placed the real key in place of 
const VT_API_KEY = '6d580ef68149b62be9853faf1ea4fdffc0391b6fdaa5b9a8f961ca812bb00bb3';

if (!VT_API_KEY) {
  console.error('❌ VT API key not set in the file.');
  process.exit(1);
}

app.use(cors());
app.use(express.json());

// Serve static frontend from ./public
app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Submit URL for analysis to VirusTotal
app.post('/api/scan', async (req, res) => {
  try {
    const { url } = req.body;
    if (!url || typeof url !== 'string') return res.status(400).json({ error: 'Missing or invalid URL' });

    const params = new URLSearchParams();
    params.append('url', url);

    const vtRes = await axios.post('https://www.virustotal.com/api/v3/urls', params.toString(), {
      headers: { 'x-apikey': VT_API_KEY, 'Content-Type': 'application/x-www-form-urlencoded' }
    });

    const analysisId = vtRes && vtRes.data && vtRes.data.data && vtRes.data.data.id;
    if (!analysisId) {
      console.warn('No analysis id returned from VT:', vtRes && vtRes.data);
      return res.status(500).json({ error: 'No analysis id returned from VirusTotal' });
    }
    return res.json({ data: { id: analysisId } });
  } catch (err) {
    console.error('Error submitting scan:', err && (err.response && err.response.data) || err.message || err);
    return res.status(500).json({ error: (err && err.response && err.response.data) || err.message || 'Failed to submit scan' });
  }
});

// Fetch analysis result from VirusTotal
app.get('/api/analysis/:id', async (req, res) => {
  const id = req.params.id;
  if (!id) return res.status(400).json({ error: 'Missing analysis id' });

  try {
    const url = 'https://www.virustotal.com/api/v3/analyses/' + encodeURIComponent(id);
    const vtRes = await axios.get(url, {
      headers: { 'x-apikey': VT_API_KEY }
    });
    return res.json(vtRes.data);
  } catch (err) {
    console.error('Error fetching analysis:', (err && err.response && err.response.data) || err.message || err);
    const status = err && err.response && err.response.status || 500;
    return res.status(status).json({ error: (err && err.response && err.response.data) || err.message || 'Failed to fetch analysis' });
  }
});

app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('✅ Server running at http://0.0.0.0:' + PORT);
});
