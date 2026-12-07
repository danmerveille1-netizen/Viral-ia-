import express from "express";
import cors from "cors";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { execFile } from "child_process";
import { promisify } from "util";
import { GoogleGenAI } from "@google/genai";

const execFileAsync = promisify(execFile);
const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@viralab.com").toLowerCase();
const ADMIN_SECRET = process.env.ADMIN_SECRET || "CHANGEZ_CE_MOT_DE_PASSE_ADMIN";
const MAX_VIDEO_SECONDS = 420; // Plafond strict : 7 minutes

const PLANS = {
  week: { label: "1 Semaine", priceUsd: 5, days: 7 },
  month: { label: "1 Mois", priceUsd: 15, days: 30 },
  year: { label: "1 An", priceUsd: 25, days: 365 },
};

app.use(cors());
app.use(express.json({ limit: "3mb" }));
app.use(express.static("public"));

const DATA_DIR = path.resolve("data");
const JOBS_DIR = path.resolve("jobs");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(JOBS_DIR, { recursive: true });

const DB_FILE = path.join(DATA_DIR, "db.json");
if (!fs.existsSync(DB_FILE)) {
  fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], tokens: {}, codes: [] }, null, 2));
}

function readDb() {
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}
function writeDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function hashPassword(pwd, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(pwd, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(pwd, stored) {
  const [salt, orig] = stored.split(":");
  const hash = crypto.scryptSync(pwd, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(orig, "hex"), Buffer.from(hash, "hex"));
}

function hasActiveAccess(user) {
  if (!user) return false;
  if (user.isAdmin) return true; // Toujours gratuit pour le propriétaire
  return user.expiresAt && new Date(user.expiresAt).getTime() > Date.now();
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Connexion requise." });
  const db = readDb();
  const email = db.tokens[token];
  const user = db.users.find((u) => u.email === email);
  if (!user) return res.status(401).json({ error: "Session expirée." });
  req.user = user;
  req.token = token;
  next();
}

// ---------- AUTHENTIFICATION & MODE GRATUIT PROPRIÉTAIRE ----------
app.post("/api/auth/register", (req, res) => {
  const { email, password, adminKey } = req.body || {};
  if (!email || !password || password.length < 6) {
    return res.status(400).json({ error: "Email valide et mot de passe (6+ caractères) requis." });
  }
  const cleanEmail = email.trim().toLowerCase();
  const db = readDb();
  if (db.users.some((u) => u.email === cleanEmail)) {
    return res.status(400).json({ error: "Cet email existe déjà." });
  }

  const isAdmin = cleanEmail === ADMIN_EMAIL && adminKey === ADMIN_SECRET;
  const user = {
    email: cleanEmail,
    passwordHash: hashPassword(password),
    isAdmin,
    plan: isAdmin ? "admin_free" : "none",
    expiresAt: isAdmin ? "2099-12-31T23:59:59.000Z" : null,
  };
  db.users.push(user);
  const token = crypto.randomBytes(24).toString("hex");
  db.tokens[token] = cleanEmail;
  writeDb(db);

  res.json({
    token,
    user: { email: user.email, isAdmin: user.isAdmin, plan: user.plan, expiresAt: user.expiresAt, active: hasActiveAccess(user) },
  });
});

app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body || {};
  const cleanEmail = (email || "").trim().toLowerCase();
  const db = readDb();
  const user = db.users.find((u) => u.email === cleanEmail);
  if (!user || !verifyPassword(password || "", user.passwordHash)) {
    return res.status(401).json({ error: "Email ou mot de passe incorrect." });
  }
  const token = crypto.randomBytes(24).toString("hex");
  db.tokens[token] = user.email;
  writeDb(db);
  res.json({
    token,
    user: { email: user.email, isAdmin: user.isAdmin, plan: user.plan, expiresAt: user.expiresAt, active: hasActiveAccess(user) },
  });
});

app.get("/api/auth/me", authMiddleware, (req, res) => {
  const u = req.user;
  res.json({
    email: u.email,
    isAdmin: u.isAdmin,
    plan: u.plan,
    expiresAt: u.expiresAt,
    active: hasActiveAccess(u),
    plans: PLANS,
  });
});

// ---------- ABONNEMENTS (5$/sem, 15$/mois, 25$/an) & CODES ADMIN ----------
app.post("/api/admin/generate-code", authMiddleware, (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: "Réservé au propriétaire." });
  const { plan = "month" } = req.body || {};
  if (!PLANS[plan]) return res.status(400).json({ error: "Plan invalide." });

  const code = `V3D-${plan.toUpperCase()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const db = readDb();
  db.codes.push({ code, plan, usedBy: null, createdAt: new Date().toISOString() });
  writeDb(db);
  res.json({ code, plan: PLANS[plan] });
});

app.post("/api/billing/redeem", authMiddleware, (req, res) => {
  const { code } = req.body || {};
  const db = readDb();
  const entry = db.codes.find((c) => c.code === (code || "").trim().toUpperCase() && !c.usedBy);
  if (!entry) return res.status(400).json({ error: "Code invalide ou déjà utilisé." });

  const user = db.users.find((u) => u.email === req.user.email);
  const planInfo = PLANS[entry.plan];
  const baseTime = user.expiresAt && new Date(user.expiresAt) > new Date() ? new Date(user.expiresAt).getTime() : Date.now();
  user.plan = entry.plan;
  user.expiresAt = new Date(baseTime + planInfo.days * 86400 * 1000).toISOString();
  entry.usedBy = user.email;
  writeDb(db);

  res.json({
    message: `Abonnement ${planInfo.label} (${planInfo.priceUsd}$) activé !`,
    plan: user.plan,
    expiresAt: user.expiresAt,
    active: true,
  });
});

// Création session paiement Stripe (optionnelle si STRIPE_SECRET_KEY est définie)
app.post("/api/billing/checkout", authMiddleware, async (req, res) => {
  const { plan = "month" } = req.body || {};
  const info = PLANS[plan];
  if (!info) return res.status(400).json({ error: "Plan inconnu." });

  if (!process.env.STRIPE_SECRET_KEY) {
    return res.json({
      mode: "manual",
      message: `Tarif ${info.label} : ${info.priceUsd} USD. Payez via Mobile Money / PayPal au propriétaire et entrez le code d'activation reçu.`,
    });
  }

  // Appel direct à l'API REST Stripe Checkout (sans paquet supplémentaire)
  const params = new URLSearchParams({
    mode: "payment",
    success_url: `${req.protocol}://${req.get("host")}/?paid=${plan}`,
    cancel_url: `${req.protocol}://${req.get("host")}/?cancel=1`,
    "line_items[0][price_data][currency]": "usd",
    "line_items[0][price_data][product_data][name]": `ViraLab 3D - ${info.label}`,
    "line_items[0][price_data][unit_amount]": String(info.priceUsd * 100),
    "line_items[0][quantity]": "1",
    customer_email: req.user.email,
  });

  const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.STRIPE_SECRET_KEY}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
  });
  const session = await stripeRes.json();
  if (!stripeRes.ok) return res.status(400).json({ error: session.error?.message || "Erreur Stripe" });
  res.json({ mode: "stripe", url: session.url });
});

// ---------- MOTEUR IA + FFMPEG (60 FONCTIONNALITÉS CONNECTÉES) ----------
const jobs = new Map();

function getResolution(features, platform) {
  if (features.includes("ratio_youtube") || platform === "youtube") return { w: 1920, h: 1080 };
  if (features.includes("ratio_facebook") || platform === "facebook") return { w: 1080, h: 1080 };
  if (features.includes("ratio_insta")) return { w: 1080, h: 1350 };
  return { w: 1080, h: 1920 }; // TikTok / Shorts / Reels 9:16
}

function escapeDrawtext(text) {
  return String(text || "")
    .replace(/\\/g, "\\\\")
    .replace(/:/g, "\\:")
    .replace(/'/g, "\\'")
    .replace(/\n/g, " ");
}

async function generateStoryboard(ai, script, platform, maxSeconds, features) {
  const targetMax = Math.min(MAX_VIDEO_SECONDS, Math.max(15, Number(maxSeconds) || 60));
  const paceHint = features.includes("pace_fast")
    ? "Scènes rapides de 4 à 8 secondes."
    : features.includes("pace_calm")
    ? "Scènes posées de 10 à 20 secondes."
    : "Scènes de 6 à 15 secondes.";

  const prompt = `
Tu es un réalisateur expert en vidéos virales YouTube, TikTok et Facebook.
Script de l'utilisateur :
"""
${script}
"""
Plateforme : ${platform}.
Durée max STRICTE : ${targetMax} secondes (max absolu 420s / 7 minutes).
Rythme : ${paceHint}
Options actives parmi les 60 outils : ${features.join(", ")}.

Applique ces options (hook 3s, traduction éventuelle, émojis, SEO, titres A/B YouTube, miniature, question commentaire, appel à l'action).
Réponds UNIQUEMENT en JSON valide :
{
  "totalDuration": 60,
  "viralScore": 88,
  "scenes": [
    { "duration": 8, "caption": "Texte écran court", "visualPrompt": "Detailed English visual prompt", "color": "#13132b" }
  ],
  "social": {
    "youtubeTitles": ["Titre A", "Titre B", "Titre C"],
    "youtubeDescription": "...",
    "tiktokCaption": "...",
    "facebookPost": "...",
    "thumbnailPrompt": "...",
    "bestTime": "...",
    "pinnedComment": "...",
    "hashtags": ["#ia", "#viral"]
  }
}`;

  const interaction = await ai.interactions.create({
    model: "gemini-3.8-flash",
    input: prompt,
  });

  const raw = interaction.output_text || interaction.outputs?.[0]?.text || "";
  const match = raw.match(/\{[\s\S]*\}/);
  if (!match) throw new Error("Réponse IA invalide.");
  const data = JSON.parse(match[0]);

  let total = 0;
  const safeScenes = [];
  for (const s of data.scenes || []) {
    const dur = Math.max(3, Math.min(25, Number(s.duration) || 8));
    if (total + dur > targetMax) {
      const rem = targetMax - total;
      if (rem >= 3) safeScenes.push({ ...s, duration: rem });
      break;
    }
    safeScenes.push({ ...s, duration: dur });
    total += dur;
  }

  return {
    totalDuration: total,
    viralScore: data.viralScore || 82,
    scenes: safeScenes,
    social: data.social || {},
  };
}

async function generateSceneImage(ai, visualPrompt, outPath) {
  try {
    const res = await ai.interactions.create({
      model: "gemini-3.1-flash-image",
      input: visualPrompt,
      response_modalities: ["image"],
    });
    const img = (res.outputs || []).find((o) => o.type === "image" || o.data);
    if (img?.data) {
      fs.writeFileSync(outPath, Buffer.from(img.data, "base64"));
      return true;
    }
  } catch (e) {
    console.warn("Image fallback:", e.message);
  }
  return false;
}

async function buildSceneClip(scene, idx, workDir, res, ai, features, isAdmin) {
  const clipPath = path.join(workDir, `scene_${idx}.mp4`);
  const imgPath = path.join(workDir, `scene_${idx}.png`);
  const hasImage = await generateSceneImage(ai, scene.visualPrompt, imgPath);

  let caption = scene.caption || "";
  if (features.includes("sub_upper")) caption = caption.toUpperCase();
  const safeCaption = escapeDrawtext(caption);

  const fontColor = features.includes("sub_yellow")
    ? "yellow"
    : features.includes("sub_cyan")
    ? "cyan"
    : "white";
  const yPos = features.includes("sub_center") ? "(h-text_h)/2" : "h*0.78";
  const boxOpt = features.includes("sub_box") ? "box=1:boxcolor=black@0.65:boxborderw=18:" : "";

  const drawText =
    `drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:` +
    `text='${safeCaption}':fontcolor=${fontColor}:fontsize=${Math.round(res.w * 0.04)}:` +
    `${boxOpt}x=(w-text_w)/2:y=${yPos}`;

  const filters = [
    `scale=${res.w}:${res.h}:force_original_aspect_ratio=increase`,
    `crop=${res.w}:${res.h}`,
  ];
  if (features.includes("fx_dark")) filters.push("eq=contrast=1.15:brightness=-0.05:saturation=1.2");
  if (features.includes("fx_neon")) filters.push("eq=saturation=1.6:contrast=1.2");
  filters.push(drawText);

  if (!isAdmin && !features.includes("no_watermark")) {
    filters.push("drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:text='ViraLab 3D':fontcolor=white@0.45:fontsize=22:x=w-160:y=24");
  }

  const vf = filters.join(",");

  if (hasImage) {
    await execFileAsync("ffmpeg", [
      "-y", "-loop", "1", "-t", String(scene.duration), "-i", imgPath,
      "-vf", vf, "-r", "24", "-c:v", "libx264", "-pix_fmt", "yuv420p", clipPath,
    ]);
  } else {
    const bg = /^#[0-9a-fA-F]{6}$/.test(scene.color || "") ? scene.color : "#111827";
    await execFileAsync("ffmpeg", [
      "-y", "-f", "lavfi", "-i", `color=c=${bg}:s=${res.w}x${res.h}:d=${scene.duration}:r=24`,
      "-vf", `${drawText}`, "-c:v", "libx264", "-pix_fmt", "yuv420p", clipPath,
    ]);
  }
  return clipPath;
}

async function runJob(jobId, user, script, platform, maxSeconds, features) {
  const workDir = path.join(JOBS_DIR, jobId);
  fs.mkdirSync(workDir, { recursive: true });
  try {
    if (!process.env.GEMINI_API_KEY) throw new Error("GEMINI_API_KEY manquante sur le serveur.");
    const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
    const res = getResolution(features, platform);

    jobs.set(jobId, { status: "running", progress: 12, step: "Analyse IA du script et application des fonctionnalités..." });
    const sb = await generateStoryboard(ai, script, platform, maxSeconds, features);

    const clips = [];
    for (let i = 0; i < sb.scenes.length; i++) {
      jobs.set(jobId, {
        status: "running",
        progress: 20 + Math.round(((i + 1) / sb.scenes.length) * 62),
        step: `Rendu scène ${i + 1}/${sb.scenes.length}...`,
      });
      clips.push(await buildSceneClip(sb.scenes[i], i, workDir, res, ai, features, user.isAdmin));
    }

    jobs.set(jobId, { status: "running", progress: 90, step: "Assemblage final MP4 + optimisation web..." });
    const listFile = path.join(workDir, "list.txt");
    fs.writeFileSync(listFile, clips.map((c) => `file '${c.replace(/'/g, "'\\''")}'`).join("\n"));

    const finalMp4 = path.join(workDir, "final.mp4");
    const preset = features.includes("export_fast") ? "ultrafast" : "veryfast";
    await execFileAsync("ffmpeg", [
      "-y", "-f", "concat", "-safe", "0", "-i", listFile,
      "-c:v", "libx264", "-preset", preset, "-movflags", "+faststart", finalMp4,
    ]);

    jobs.set(jobId, {
      status: "done",
      progress: 100,
      step: "Vidéo prête !",
      duration: sb.totalDuration,
      viralScore: sb.viralScore,
      social: sb.social,
      downloadUrl: `/api/download/${jobId}`,
    });
  } catch (err) {
    jobs.set(jobId, { status: "error", progress: 0, step: err.message });
  }
}

app.post("/api/create-video", authMiddleware, (req, res) => {
  if (!hasActiveAccess(req.user)) {
    return res.status(402).json({ error: "Abonnement requis (5$/semaine, 15$/mois ou 25$/an)." });
  }
  const { script, platform = "tiktok", maxDurationSeconds = 180, features = [] } = req.body || {};
  if (!script || script.trim().length < 15) {
    return res.status(400).json({ error: "Écrivez un script d'au moins 15 caractères." });
  }
  const clamped = Math.min(MAX_VIDEO_SECONDS, Math.max(15, Number(maxDurationSeconds) || 60));
  const jobId = `v3d_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  jobs.set(jobId, { status: "queued", progress: 5, step: "En file d'attente serveur..." });
  runJob(jobId, req.user, script.trim(), platform, clamped, Array.isArray(features) ? features : []);
  res.json({ jobId });
});

app.get("/api/jobs/:id", authMiddleware, (req, res) => {
  const job = jobs.get(req.params.id);
  if (!job) return res.status(404).json({ error: "Introuvable" });
  res.json(job);
});

app.get("/api/download/:id", (req, res) => {
  const file = path.join(JOBS_DIR, req.params.id, "final.mp4");
  if (!fs.existsSync(file)) return res.status(404).send("Fichier introuvable");
  res.download(file, `ViraLab3D-${req.params.id}.mp4`);
});

app.listen(PORT, () => console.log(`ViraLab 3D SaaS démarré sur le port ${PORT}`));