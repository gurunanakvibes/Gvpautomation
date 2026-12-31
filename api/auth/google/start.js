
import crypto from "crypto";

export default function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  const adminSecret = process.env.GVP_ADMIN_SECRET;
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const redirectUri = process.env.GOOGLE_REDIRECT_URI;
  const secret = process.env.OAUTH_STATE_SECRET;

  if (!adminSecret || !clientId || !redirectUri || !secret) {
    return res.status(500).send("OAuth configuration incomplete");
  }

  const cookies = Object.fromEntries(
    (req.headers.cookie || "").split(";")
      .map(v => v.trim().split("="))
      .filter(v => v.length >= 2)
      .map(([k, ...v]) => [k, v.join("=")])
  );

  const adminParts = (cookies.gvp_admin || "").split(".");
  const timestamp = adminParts[0] || "";
  const receivedSignature = adminParts[1] || "";
  const age = Date.now() - Number(timestamp);

  if (
    adminParts.length !== 2 ||
    !/^\d+$/.test(timestamp) ||
    !Number.isFinite(age) ||
    age < 0 ||
    age > 30 * 60 * 1000
  ) {
    return res.status(401).send("Admin login required");
  }

  const expectedSignature = crypto
    .createHmac("sha256", adminSecret)
    .update(timestamp)
    .digest("hex");

  const a = Buffer.from(expectedSignature);
  const b = Buffer.from(receivedSignature);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).send("Admin login required");
  }

  const state = crypto.randomBytes(32).toString("hex");

  const cookieValue = crypto
    .createHmac("sha256", secret)
    .update(state)
    .digest("hex");

  res.setHeader("Set-Cookie",
    `gvp_oauth_state=${cookieValue}; HttpOnly; Secure; SameSite=Lax; Path=/api/auth/google; Max-Age=600`
  );

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "https://www.googleapis.com/auth/youtube.upload",
    access_type: "offline",
    prompt: "consent",
    state
  });

  return res.redirect(
    302,
    `https://accounts.google.com/o/oauth2/v2/auth?${params}`
  );
}
