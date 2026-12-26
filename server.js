import express from "express";
import multer from "multer";
import cors from "cors";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

const execFileAsync = promisify(execFile);
const app = express();

const allowedOrigins = (
  process.env.ALLOWED_ORIGINS || "https://ifaloom.com,https://www.ifaloom.com"
)
  .split(",")
  .map((s) => s.trim().replace(/\/+$/, ""))
  .filter(Boolean);

function isOriginAllowed(origin) {
  if (!origin) return true;
  const normalized = origin.replace(/\/+$/, "");
  return allowedOrigins.includes(normalized);
}

const corsOptions = {
  origin(origin, cb) {
    if (isOriginAllowed(origin)) return cb(null, true);
    return cb(null, false);
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type"],
  exposedHeaders: ["Content-Disposition"],
  optionsSuccessStatus: 204,
};

// Always attach CORS headers before routes and handle preflight cleanly
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && isOriginAllowed(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin.replace(/\/+$/, ""));
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Expose-Headers", "Content-Disposition");
  }
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  return next();
});

app.use(cors(corsOptions));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
});

function withCorsErrorHeader(req, res) {
  const origin = req.headers.origin;
  if (origin && isOriginAllowed(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin.replace(/\/+$/, ""));
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Expose-Headers", "Content-Disposition");
  }
}

app.get("/health", (_req, res) => {
  res.status(200).json({ ok: true, service: "ifaloom-pdf-crypto" });
});

app.post("/protect", upload.single("file"), async (req, res) => {
  if (!req.file) {
    withCorsErrorHeader(req, res);
    return res.status(400).send("Missing PDF file.");
  }

  const userPassword = String(req.body.userPassword || "").trim();
  const ownerPassword = String(req.body.ownerPassword || userPassword).trim();
  if (!userPassword && !ownerPassword) {
    withCorsErrorHeader(req, res);
    return res.status(400).send("Password is required.");
  }

  const id = crypto.randomUUID();
  const inPath = path.join(os.tmpdir(), `${id}-in.pdf`);
  const outPath = path.join(os.tmpdir(), `${id}-out.pdf`);

  try {
    await fs.writeFile(inPath, req.file.buffer);
    await execFileAsync("qpdf", [
      "--encrypt",
      userPassword,
      ownerPassword,
      "256",
      "--",
      inPath,
      outPath,
    ]);
    const encrypted = await fs.readFile(outPath);
    withCorsErrorHeader(req, res);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", 'attachment; filename="protected.pdf"');
    res.send(encrypted);
  } catch {
    withCorsErrorHeader(req, res);
    res.status(400).send("Could not encrypt PDF. Verify the file is a valid, unencrypted PDF.");
  } finally {
    await Promise.allSettled([fs.rm(inPath, { force: true }), fs.rm(outPath, { force: true })]);
  }
});

app.post("/unlock", upload.single("file"), async (req, res) => {
  if (!req.file) {
    withCorsErrorHeader(req, res);
    return res.status(400).send("Missing PDF file.");
  }
  const password = String(req.body.password || "");

  const id = crypto.randomUUID();
  const inPath = path.join(os.tmpdir(), `${id}-in.pdf`);
  const outPath = path.join(os.tmpdir(), `${id}-out.pdf`);

  try {
    await fs.writeFile(inPath, req.file.buffer);
    await execFileAsync("qpdf", [`--password=${password}`, "--decrypt", inPath, outPath]);
    const unlocked = await fs.readFile(outPath);
    withCorsErrorHeader(req, res);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", 'attachment; filename="unlocked.pdf"');
    res.send(unlocked);
  } catch {
    withCorsErrorHeader(req, res);
    res.status(400).send("Could not unlock PDF. Check the password and file validity.");
  } finally {
    await Promise.allSettled([fs.rm(inPath, { force: true }), fs.rm(outPath, { force: true })]);
  }
});

app.use((err, req, res, _next) => {
  withCorsErrorHeader(req, res);
  if (err?.code === "LIMIT_FILE_SIZE") {
    return res.status(413).send("PDF exceeds 25 MB limit.");
  }
  console.error(err);
  return res.status(500).send(err?.message || "Internal server error.");
});

const port = Number(process.env.PORT) || 8080;
app.listen(port, () => console.log(`Listening on ${port}`));