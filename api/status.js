export default function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const required = [
    "SUPABASE_URL",
    "SUPABASE_SERVICE_ROLE_KEY",
    "GOOGLE_CLIENT_ID",
    "GOOGLE_CLIENT_SECRET",
    "GOOGLE_REDIRECT_URI",
    "OAUTH_STATE_SECRET"
  ];

  const status = {};
  for (const key of required) {
    status[key] = Boolean(process.env[key]);
  }

  return res.status(200).json({
    app: "GVP Automation 2.0",
    configured: required.every(key => status[key]),
    environment: status
  });
}
