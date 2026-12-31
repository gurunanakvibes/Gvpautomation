
import crypto from "crypto";

export default function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  const secret = process.env.GVP_ADMIN_SECRET;

  if (!secret) {
    return res.status(500).send("Admin login is not configured");
  }

  if (req.method === "GET") {
    return res.status(200).send(`
      <!doctype html>
      <html>
        <head>
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>GVP Admin Login</title>
        </head>
        <body style="font-family:Arial;max-width:380px;margin:60px auto;padding:20px">
          <h2>GVP Admin Login</h2>
          <form method="POST">
            <input
              name="adminSecret"
              type="password"
              placeholder="Admin password"
              required
              style="width:100%;padding:12px;box-sizing:border-box"
            >
            <button type="submit" style="margin-top:14px;padding:12px;width:100%">
              Login
            </button>
          </form>
        </body>
      </html>
    `);
  }

  if (req.method !== "POST") {
    return res.status(405).send("Method not allowed");
  }

  const supplied = String(req.body?.adminSecret || "");
  const a = Buffer.from(secret);
  const b = Buffer.from(supplied);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).send("Incorrect admin password");
  }

  const timestamp = Date.now().toString();

  const signature = crypto
    .createHmac("sha256", secret)
    .update(timestamp)
    .digest("hex");

  res.setHeader(
    "Set-Cookie",
    `gvp_admin=${timestamp}.${signature}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=1800`
  );

  return res.redirect(303, "/api/auth/google/start");
}
