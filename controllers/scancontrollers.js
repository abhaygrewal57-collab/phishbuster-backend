import axios from "axios";

export const scanUrl = async (req, res) => {
  const { url } = req.body;
  const apiKey = process.env.VIRUSTOTAL_API_KEY;

  try {
    const response = await axios.post(
      "https://www.virustotal.com/api/v3/urls",
      new URLSearchParams({ url }),
      { headers: { "x-apikey": apiKey } }
    );

    res.json(response.data);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Failed to scan URL" });
  }
};
