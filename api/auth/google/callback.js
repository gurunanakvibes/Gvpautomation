
import crypto from "crypto";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  const { code, state, error } = req.query;

  if (error) {
    return res.status(400).send("Google OAuth denied");
  }

  if (!code || !state) {
    return res.status(400).send("Missing OAuth parameters");
  }

  const secret = process.env.OAUTH_STATE_SECRET;
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const redirectUri = process.env.GOOGLE_REDIRECT_URI;
  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const adminSecret = process.env.GVP_ADMIN_SECRET;

  if (
    ![
      secret,
      clientId,
      clientSecret,
      redirectUri,
      supabaseUrl,
      serviceKey,
      adminSecret
    ].every(Boolean)
  ) {
    return res.status(500).send("Server configuration incomplete");
  }

  // Read cookies
  const cookies = Object.fromEntries(
    (req.headers.cookie || "")
      .split(";")
      .map(v => v.trim().split("="))
      .filter(v => v.length >= 2)
      .map(([k, ...v]) => [k, v.join("=")])
  );

  // Verify admin session
  const adminParts = (cookies.gvp_admin || "").split(".");
  const adminTimestamp = adminParts[0] || "";
  const adminSignature = adminParts[1] || "";
  const adminAge = Date.now() - Number(adminTimestamp);

  if (
    adminParts.length !== 2 ||
    !/^\d+$/.test(adminTimestamp) ||
    !Number.isFinite(adminAge) ||
    adminAge < 0 ||
    adminAge > 30 * 60 * 1000
  ) {
    return res.status(401).send("Admin login required");
  }

  const expectedAdminSignature = crypto
    .createHmac("sha256", adminSecret)
    .update(adminTimestamp)
    .digest("hex");

  const adminA = Buffer.from(expectedAdminSignature);
  const adminB = Buffer.from(adminSignature);

  if (
    adminA.length !== adminB.length ||
    !crypto.timingSafeEqual(adminA, adminB)
  ) {
    return res.status(401).send("Admin login required");
  }

  // Verify OAuth state
  const expectedState = crypto
    .createHmac("sha256", secret)
    .update(state)
    .digest("hex");

  const receivedState = cookies.gvp_oauth_state || "";

  const stateA = Buffer.from(expectedState);
  const stateB = Buffer.from(receivedState);

  if (
    stateA.length !== stateB.length ||
    !crypto.timingSafeEqual(stateA, stateB)
  ) {
    return res.status(403).send("Invalid OAuth state");
  }

  try {
    // Exchange authorization code for tokens
    const tokenResponse = await fetch(
      "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          code,
          client_id: clientId,
          client_secret: clientSecret,
          redirect_uri: redirectUri,
          grant_type: "authorization_code"
        })
      }
    );

    const tokens = await tokenResponse.json();

    if (!tokenResponse.ok) {
      return res.status(400).send(
        "Google token exchange failed: " +
        (tokens.error || "unknown error")
      );
    }

    if (!tokens.refresh_token) {
      return res.status(400).send(
        "Refresh token unavailable. Re-authorize with consent."
      );
    }

    // Encrypt refresh token
    const key = crypto
      .createHash("sha256")
      .update(secret + ":gvp-token-encryption")
      .digest();

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

    const encrypted = Buffer.concat([
      cipher.update(tokens.refresh_token, "utf8"),
      cipher.final()
    ]);

    // Store encrypted token in Supabase
    const result = await fetch(
      `${supabaseUrl}/rest/v1/gvp_settings`,
      {
        method: "POST",
        headers: {
          apikey: serviceKey,
          Authorization: `Bearer ${serviceKey}`,
          "Content-Type": "application/json",
          Prefer: "return=minimal"
        },
        body: JSON.stringify({
          google_refresh_token_encrypted: encrypted.toString("base64"),
          google_token_iv: iv.toString("base64"),
          google_token_tag: cipher.getAuthTag().toString("base64"),
          google_connected_at: new Date().toISOString()
        })
      }
    );

    if (!result.ok) {
  const dbError = await result.text();

  return res.status(500).send(
    `Secure token storage failed (${result.status}): ${dbError.slice(0, 500)}`
  );
    }

    res.setHeader("Set-Cookie", [
      "gvp_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    ]);

    return res.status(200).send(
      "GVP Google connection successful!"
    );

  } catch (err) {
    return res.status(500).send("OAuth callback failed");
  }
}
