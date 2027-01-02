
import crypto from "crypto";

function checkAdmin(req) {
  const secret = process.env.GVP_ADMIN_SECRET;
  if (!secret) return false;

  const cookies = Object.fromEntries(
    (req.headers.cookie || "")
      .split(";")
      .map(v => v.trim().split("="))
      .filter(v => v.length >= 2)
      .map(([k, ...v]) => [k, v.join("=")])
  );

  const parts = (cookies.gvp_admin || "").split(".");
  const timestamp = parts[0] || "";
  const signature = parts[1] || "";
  const age = Date.now() - Number(timestamp);

  if (
    parts.length !== 2 ||
    !/^\d+$/.test(timestamp) ||
    age < 0 ||
    age > 30 * 60 * 1000
  ) return false;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(timestamp)
    .digest("hex");

  const a = Buffer.from(expected);
  const b = Buffer.from(signature);

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "application/json");

  if (!["GET", "POST"].includes(req.method)) {
    return res.status(405).json({ error: "Method not allowed" });
  }

  if (!checkAdmin(req)) {
    return res.status(401).json({ error: "Admin login required" });
  }

  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) {
    return res.status(500).json({ error: "Server configuration incomplete" });
  }

  const headers = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    "Content-Type": "application/json"
  };

  try {
    const read = await fetch(
      `${url}/rest/v1/gvp_settings?select=id,automation_enabled,default_privacy&order=created_at.desc&limit=1`,
      { headers }
    );

    if (!read.ok) {
  const details = await read.text();
  return res.status(500).json({
    error: "Could not read settings",
    status: read.status,
    details: details.slice(0, 500)
  });
    }

    const rows = await read.json();
    const settings = rows[0];

    if (!settings) {
      return res.status(404).json({ error: "Settings row not found" });
    }

    if (req.method === "GET") {
      return res.status(200).json({
        automation_enabled: settings.automation_enabled,
        default_privacy: settings.default_privacy
      });
    }

    const enabled = req.body?.automation_enabled;

    if (typeof enabled !== "boolean") {
      return res.status(400).json({
        error: "automation_enabled must be true or false"
      });
    }

    const update = await fetch(
      `${url}/rest/v1/gvp_settings?id=eq.${encodeURIComponent(settings.id)}`,
      {
        method: "PATCH",
        headers: {
          ...headers,
          Prefer: "return=representation"
        },
        body: JSON.stringify({
          automation_enabled: enabled,
          updated_at: new Date().toISOString()
        })
      }
    );

    if (!update.ok) {
      return res.status(500).json({ error: "Could not update automation setting" });
    }

    const updated = await update.json();

    return res.status(200).json({
      success: true,
      automation_enabled: updated[0]?.automation_enabled
    });

  } catch (error) {
    return res.status(500).json({ error: "Server error" });
  }
}
