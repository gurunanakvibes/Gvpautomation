
import crypto from "crypto";

export default function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  const adminSecret = process.env.GVP_ADMIN_SECRET;

  if (!adminSecret) {
    return res.status(500).json({
      error: "Admin configuration missing"
    });
  }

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
    !Number.isFinite(age) ||
    age < 0 ||
    age > 30 * 60 * 1000
  ) {
    return res.status(401).json({
      error: "Admin login required"
    });
  }

  const expected = crypto
    .createHmac("sha256", adminSecret)
    .update(timestamp)
    .digest("hex");

  const a = Buffer.from(expected);
  const b = Buffer.from(signature);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return res.status(401).json({
      error: "Admin login required"
    });
  }

  const clientId = process.env.GOOGLE_CLIENT_ID || "";
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET || "";
  const redirectUri = process.env.GOOGLE_REDIRECT_URI || "";
  const stateSecret = process.env.OAUTH_STATE_SECRET || "";

  return res.status(200).json({
    app: "GVP OAuth Diagnostic",
    checks: {
      clientIdPresent: !!clientId,
      clientIdFormat: clientId.trim().endsWith(
        ".apps.googleusercontent.com"
      ),
      clientIdHasWhitespace: clientId !== clientId.trim(),
      clientSecretPresent: !!clientSecret,
      redirectUriPresent: !!redirectUri,
      redirectUriCorrect:
        redirectUri ===
        "https://gvpautomation.vercel.app/api/auth/google/callback",
      redirectUriHasWhitespace: redirectUri !== redirectUri.trim(),
      stateSecretPresent: !!stateSecret,
      adminSecretPresent: !!adminSecret
    }
  });
}
