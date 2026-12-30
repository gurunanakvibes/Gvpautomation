import crypto from "crypto";

export default function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  const clientId = process.env.GOOGLE_CLIENT_ID;
  const redirectUri = process.env.GOOGLE_REDIRECT_URI;
  const secret = process.env.OAUTH_STATE_SECRET;

  if (!clientId || !redirectUri || !secret) {
    return res.status(500).send("OAuth configuration incomplete");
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
