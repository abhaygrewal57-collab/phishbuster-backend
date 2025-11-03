// ------------------------------
// server.cjs — PhishBuster Backend (API-only, clean version)
// ------------------------------

const path = require("path");
require("dotenv").config({ path: path.join(__dirname, "a.env") });

const express = require("express");
const cors = require("cors");
const axios = require("axios");

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || "0.0.0.0";

// ✅ Load VirusTotal API key
const VT_API_KEY = process.env.VT_API_KEY;
if (!VT_API_KEY) {
  console.error("❌ VirusTotal API key not found. Make sure a.env contains VT_API_KEY=");
  process.exit(1);
}

// ✅ Middleware
app.use(cors());
app.use(express.json());

// ------------------------------
// 🔐 API Routes
// ------------------------------

// POST /api/scan — submit URL to VirusTotal
app.post("/api/scan", async (req, res) => {
  try {
    const { url } = req.body;
    if (!url || typeof url !== "string")
      return res.status(400).json({ error: "Missing or invalid URL" });

    console.log(`🔍 Submitting scan for: ${url}`);

    const params = new URLSearchParams();
    params.append("url", url);

    const vtRes = await axios.post(
      "https://www.virustotal.com/api/v3/urls",
      params.toString(),
      {
        headers: {
          "x-apikey": VT_API_KEY,
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }
    );

    const analysisId = vtRes?.data?.data?.id;
    if (!analysisId) {
      console.warn("⚠️  No analysis id returned from VirusTotal:", vtRes.data);
      return res
        .status(500)
        .json({ error: "No analysis id returned from VirusTotal" });
    }

    console.log(`✅ Scan submitted (Analysis ID: ${analysisId})`);
    return res.json({ data: { id: analysisId } });
  } catch (err) {
    console.error(
      "❌ Error submitting scan:",
      err?.response?.data || err.message || err
    );
    const message =
      err?.response?.data?.error?.message ||
      err.message ||
      "Failed to submit scan";
    return res.status(500).json({ error: message });
  }
});

// GET /api/analysis/:id — fetch VirusTotal analysis
app.get("/api/analysis/:id", async (req, res) => {
  const id = req.params.id;
  if (!id) return res.status(400).json({ error: "Missing analysis id" });

  try {
    const vtRes = await axios.get(
      `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`,
      { headers: { "x-apikey": VT_API_KEY } }
    );

    return res.json(vtRes.data);
  } catch (err) {
    console.error(
      "❌ Error fetching analysis:",
      err?.response?.data || err.message || err
    );
    const status = err?.response?.status || 500;
    const message =
      err?.response?.data || err.message || "Failed to fetch analysis";
    return res.status(status).json({ error: message });
  }
});

// GET /health — simple uptime check
app.get("/health", (req, res) => {
  res.json({ status: "ok", uptime: process.uptime() });
});

// ------------------------------
// 🚀 Start Server
// ------------------------------
app.listen(PORT, HOST, () => {
  console.log(`🚀 Backend running at http://${HOST}:${PORT}`);
  console.log("✅ API routes ready: /api/scan, /api/analysis/:id, /health");
});
