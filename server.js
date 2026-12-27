const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const helmet = require("helmet");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, "villain.sqlite"));
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('owner','admin')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,
  cn_tiktok TEXT NOT NULL,
  sv TEXT NOT NULL,
  screenshot TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  note TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL,
  whatsapp TEXT NOT NULL
);
`);

const ownerUsername = process.env.OWNER_USERNAME;
const ownerPassword = process.env.OWNER_PASSWORD;

if (ownerUsername && ownerPassword && ownerPassword.length >= 12) {
  const exists = db.prepare(
    "SELECT id FROM users WHERE username=?"
  ).get(ownerUsername);

  if (!exists) {
    db.prepare(
      "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)"
    ).run(
      ownerUsername,
      bcrypt.hashSync(ownerPassword, 12),
      "owner"
    );
  }
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: DATA_DIR
  }),
  secret: process.env.SESSION_SECRET ||
    "development-only-change-this-secret",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
}));

app.use(express.static(path.join(__dirname, "public")));

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, crypto.randomBytes(16).toString("hex") + ext);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    const ok = [
      "image/jpeg",
      "image/png",
      "image/webp"
    ].includes(file.mimetype);

    cb(
      ok ? null : new Error("Format gambar mesti JPG, PNG atau WEBP."),
      ok
    );
  }
});

function esc(s = "") {
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));
}

function page(title, body, active = "") {
  return `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#090809">
<title>${esc(title)} · VILLAIN</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<div class="grain"></div>

<header class="topbar">
<a class="brand" href="/">
<span class="brand-mark">V</span>
<span><b>VILLAIN</b><small>NEVER DEAD</small></span>
</a>

<nav>
<a class="${active === "home" ? "active" : ""}" href="/">Home</a>
<a href="/#about">About</a>
<a href="/status">Check status</a>
<a href="/login">Admin</a>
</nav>

<a class="nav-cta" href="/apply">
<i></i> Recruitment open
</a>

<button class="menu-toggle" aria-label="Open menu">☰</button>
</header>

<main>${body}</main>

<footer class="footer">
<span>♛ &nbsp; VILLAIN — NEVER DEAD</span>
<span>Legends Never Die. Villains Never Dead.</span>
<span>OPMEM SYSTEM</span>
</footer>

<script src="/app.js"></script>
</body>
</html>`;
}

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  next();
}

function requireOwner(req, res, next) {
  if (!req.session.user || req.session.user.role !== "owner") {
    return res.status(403).send(page(
      "Forbidden",
      `<section class="form-wrap">
        <h1>Access denied</h1>
        <p>Halaman ini hanya untuk OWNER.</p>
        <a class="btn" href="/admin">Back to dashboard</a>
      </section>`
    ));
  }
  next();
}

// HOME
app.get("/", (req, res) => {
  const body = `
<section class="hero">
  <div class="hero-copy">
    <p class="eyebrow">
      <span class="pulse"></span>
      OPEN MEMBER RECRUITMENT
      <span class="line"></span>
    </p>

    <p class="overline">THE NEXT CHAPTER STARTS HERE</p>

    <h1>VILLAIN<span>NEVER DEAD</span></h1>

    <p class="tagline">
      Legends Never Die. <em>Villains Never Dead.</em>
    </p>

    <p class="intro">
      Bukan sekadar nama di dalam list. Masuk dengan attitude,
      aktif bersama, dan bawa nama VILLAIN dengan bangga.
    </p>

    <div class="hero-actions">
      <a class="btn btn-primary burst" href="/apply">
        Join the Villain <span>↗</span>
      </a>
      <a class="btn btn-quiet" href="/status">
        Check application <span>⌕</span>
      </a>
    </div>

    <div class="hero-foot">
      <span>01 / COMMUNITY</span>
      <span>EST. NEVER DEAD</span>
      <span>NO TOXIC · STAY LOYAL</span>
    </div>
  </div>

  <div class="hero-art" aria-label="Decorative V emblem">
    <div class="orbit orbit-one"></div>
    <div class="orbit orbit-two"></div>
    <div class="moon"></div>
    <div class="crest"><span>V</span><small>VILLAIN</small></div>
    <div class="art-caption">
      <b>01</b><span>THE ORDER<br>OF THE UNBROKEN</span>
    </div>
    <div class="vertical-word">NEVER DEAD</div>
    <div class="slash"></div>
  </div>

  <aside class="recruit-card">
    <span class="card-kicker">RECRUITMENT / 2026</span>
    <h2>We are<br><em>looking for you.</em></h2>
    <div class="card-rule"></div>
    <p><b>REQUIREMENTS</b></p>
    <ul>
      <li>TikTok CN + SS</li>
      <li>Active & loyal</li>
      <li>Respect each member</li>
      <li>No toxic behaviour</li>
    </ul>
    <span class="card-stamp">VND<br>EST. ∞</span>
  </aside>
</section>

<section class="manifesto" id="about">
  <div>
    <span class="eyebrow">OUR PRINCIPLE</span>
    <h2>More than a<br><em>name.</em></h2>
  </div>
  <p>
    VILLAIN dibina oleh orang yang hadir, saling support,
    dan jaga circle. Kami tak cari yang sempurna —
    kami cari yang betul-betul nak jadi sebahagian daripada perjalanan ni.
  </p>
  <div class="manifesto-mark">V.</div>
</section>

<section class="bottom-cta">
  <span>YOUR STORY. OUR LEGACY.</span>
  <a href="/apply">Apply to join <b>↗</b></a>
</section>`;

  res.send(page("Home", body, "home"));
});

// APPLY FORM
app.get("/apply", (req, res) => {
  const body = `
<section class="form-wrap">
  <div class="form-heading">
    <span class="eyebrow">APPLICATION / 01</span>
    <h1>Enter the <em>circle.</em></h1>
    <p>Isi maklumat dengan betul. Admin akan semak permohonan kau.</p>
  </div>

  <form class="panel form-panel"
    method="post"
    action="/apply"
    enctype="multipart/form-data">

    <label>
      CN TikTok
      <small>
        Format CN akan menggunakan awalan ⵢv di depan nama kau
      </small>

      <div class="cn-input-wrap">
        <span class="cn-prefix">ⵢv</span>
        <input
          name="cn_tiktok"
          placeholder="nama"
          maxlength="70"
          required>
      </div>
    </label>

    <label>
      SS TikTok
      <small>
        Screenshot profile TikTok · JPG / PNG / WEBP · maksimum 5MB
      </small>
      <input
        type="file"
        name="screenshot"
        accept="image/png,image/jpeg,image/webp"
        required>
    </label>

    <button class="btn btn-primary burst submit-btn" type="submit">
      Submit application <span>↗</span>
    </button>

    <p class="form-note">
      Selepas hantar, simpan kod permohonan yang dipaparkan.
    </p>
  </form>
</section>`;

  res.send(page("Apply", body));
});

// SUBMIT APPLICATION
app.post("/apply", (req, res) => {
  upload.single("screenshot")(req, res, err => {
    if (err) {
      return res.status(400).send(page(
        "Upload error",
        `<section class="form-wrap">
          <h1>Upload failed</h1>
          <p>${esc(err.message)}</p>
          <a class="btn" href="/apply">Try again</a>
        </section>`
      ));
    }

    const enteredName = String(req.body.cn_tiktok || "")
      .trim()
      .replace(/^ⵢv\s*/i, "");

    if (!req.file || !enteredName) {
      return res.status(400).send(page(
        "Missing details",
        `<section class="form-wrap">
          <h1>Incomplete form</h1>
          <a class="btn" href="/apply">Back</a>
        </section>`
      ));
    }

    const cnTikTok = "ⵢv" + enteredName;
    const code = "VND-" +
      crypto.randomBytes(3).toString("hex").toUpperCase();

    // Kolom lama SV dikosongkan demi kompatibilitas database.
    db.prepare(`
      INSERT INTO applications(code,cn_tiktok,sv,screenshot)
      VALUES(?,?,?,?)
    `).run(code, cnTikTok, "", req.file.filename);

    res.send(page(
      "Application sent",
      `<section class="form-wrap success-wrap">
        <span class="eyebrow">APPLICATION RECEIVED</span>
        <div class="success-symbol">✓</div>
        <h1>You're in the <em>review list.</em></h1>
        <p>Simpan kod ini untuk semak status permohonan.</p>

        <div class="code-box">
          ${code}
          <button class="copy-code" data-copy="${code}">COPY</button>
        </div>

        <a class="btn btn-primary" href="/status">
          Check status <span>↗</span>
        </a>
      </section>`
    ));
  });
});

// CHECK STATUS
app.get("/status", (req, res) => {
  res.send(page(
    "Check status",
    `<section class="form-wrap">
      <div class="form-heading">
        <span class="eyebrow">APPLICATION / TRACKING</span>
        <h1>Know your <em>status.</em></h1>
        <p>Masukkan kod yang kau dapat selepas hantar borang.</p>
      </div>

      <form class="panel form-panel" method="post" action="/status">
        <label>
          Application code
          <input name="code" placeholder="VND-XXXXXX" required>
        </label>
        <button class="btn btn-primary" type="submit">
          Find application <span>↗</span>
        </button>
      </form>
    </section>`
  ));
});

app.post("/status", (req, res) => {
  const a = db.prepare(`
    SELECT code,status,note,created_at
    FROM applications
    WHERE code=?
  `).get(String(req.body.code || "").trim().toUpperCase());

  if (!a) {
    return res.send(page(
      "Not found",
      `<section class="form-wrap">
        <h1>Code not found.</h1>
        <p>Periksa semula kod permohonan kau.</p>
        <a class="btn" href="/status">Try again</a>
      </section>`
    ));
  }

  let details = `
    <span class="status-pill ${a.status.toLowerCase()}">${a.status}</span>
    <p>Application code: <b>${esc(a.code)}</b></p>
  `;

  if (a.status === "ACCEPTED") {
    const contacts = db.prepare(
      "SELECT label,whatsapp FROM contacts ORDER BY id"
    ).all();

    details += `
      <h3>Contact an admin</h3>
      <p>Hubungi salah satu admin di bawah untuk langkah seterusnya.</p>
    `;

    details += contacts.length
      ? contacts.map(c => `
        <a class="contact-row"
          href="https://wa.me/${esc(c.whatsapp.replace(/\D/g, ""))}"
          target="_blank"
          rel="noreferrer">
          <span>${esc(c.label)}</span>
          <b>${esc(c.whatsapp)} ↗</b>
        </a>
      `).join("")
      : `<p>Contact admin belum ditetapkan. Sila semak semula kemudian.</p>`;

  } else if (a.status === "REJECTED") {
    details += `
      <p>
        Maaf, permohonan kali ini belum berjaya.
        Terima kasih kerana mencuba.
      </p>
    `;
  } else {
    details += `
      <p>
        Permohonan kau masih dalam semakan admin.
        Sila check semula nanti.
      </p>
    `;
  }

  if (a.note) {
    details += `<p class="admin-note">Note: ${esc(a.note)}</p>`;
  }

  res.send(page(
    "Application status",
    `<section class="form-wrap">
      <span class="eyebrow">TRACKING RESULT</span>
      <h1>Your application.</h1>
      <div class="panel result-panel">
        ${details}
        <a class="btn btn-quiet" href="/status">Back to status</a>
      </div>
    </section>`
  ));
});

// ADMIN LOGIN
app.get("/login", (req, res) => {
  res.send(page(
    "Admin login",
    `<section class="form-wrap login-wrap">
      <span class="eyebrow">RESTRICTED ACCESS</span>
      <h1>Admin <em>entry.</em></h1>

      <form class="panel form-panel" method="post" action="/login">
        <label>
          Username
          <input name="username" autocomplete="username" required>
        </label>

        <label>
          Password
          <input
            name="password"
            type="password"
            autocomplete="current-password"
            required>
        </label>

        <button class="btn btn-primary" type="submit">
          Sign in <span>↗</span>
        </button>
      </form>
    </section>`
  ));
});

app.post("/login", (req, res) => {
  const u = db.prepare(
    "SELECT * FROM users WHERE username=?"
  ).get(String(req.body.username || ""));

  if (
    !u ||
    !bcrypt.compareSync(
      String(req.body.password || ""),
      u.password_hash
    )
  ) {
    return res.status(401).send(page(
      "Login failed",
      `<section class="form-wrap">
        <h1>Login failed.</h1>
        <p>Username atau password tak tepat.</p>
        <a class="btn" href="/login">Try again</a>
      </section>`
    ));
  }

  req.session.user = {
    id: u.id,
    username: u.username,
    role: u.role
  };

  res.redirect("/admin");
});

// LOGOUT
app.post("/logout", requireAuth, (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

// ADMIN DASHBOARD
app.get("/admin", requireAuth, (req, res) => {
  const apps = db.prepare(
    "SELECT * FROM applications ORDER BY id DESC"
  ).all();

  const admins = req.session.user.role === "owner"
    ? db.prepare(
        "SELECT id,username,created_at FROM users WHERE role='admin' ORDER BY id"
      ).all()
    : [];

  const contacts = db.prepare(
    "SELECT * FROM contacts ORDER BY id"
  ).all();

  const rows = apps.map(a => `
    <article class="application-row">
      <div class="app-main">
        <span class="status-pill ${a.status.toLowerCase()}">
          ${a.status}
        </span>

        <h3>${esc(a.cn_tiktok)}</h3>
        <p>${esc(a.code)} · ${esc(a.created_at)}</p>

        <a class="ss-link" href="/proof/${a.id}" target="_blank">
          View TikTok screenshot ↗
        </a>
      </div>

      <form class="review-form" method="post" action="/review/${a.id}">
        <input
          name="note"
          placeholder="Optional note"
          value="${esc(a.note)}">

        <button name="status" value="ACCEPTED" class="mini-btn accept">
          Accept
        </button>

        <button name="status" value="REJECTED" class="mini-btn reject">
          Reject
        </button>
      </form>
    </article>
  `).join("") || `<p class="empty-state">Belum ada permohonan masuk.</p>`;

  let ownerTools = "";

  if (req.session.user.role === "owner") {
    ownerTools = `
      <section class="admin-tools">

        <div class="panel tool-panel">
          <span class="eyebrow">OWNER CONTROL</span>
          <h2>Admin access</h2>

          <form method="post" action="/admins/add" class="inline-form">
            <input name="username" placeholder="New admin username" required>
            <input
              name="password"
              type="password"
              placeholder="Password (min. 12 chars)"
              required>
            <button class="mini-btn accept">Add admin</button>
          </form>

          ${admins.map(a => `
            <div class="manage-row">
              <span>${esc(a.username)}</span>
              <form method="post" action="/admins/${a.id}/remove">
                <button class="mini-btn reject">Remove</button>
              </form>
            </div>
          `).join("")}
        </div>

        <div class="panel tool-panel">
          <span class="eyebrow">ACCEPTED APPLICANTS</span>
          <h2>WhatsApp contacts</h2>

          <form method="post" action="/contacts/add" class="inline-form">
            <input name="label" placeholder="Admin name / label" required>
            <input name="whatsapp" placeholder="60123456789" required>
            <button class="mini-btn accept">Add contact</button>
          </form>

          ${contacts.map(c => `
            <div class="manage-row">
              <span>${esc(c.label)} · ${esc(c.whatsapp)}</span>
              <form method="post" action="/contacts/${c.id}/remove">
                <button class="mini-btn reject">Remove</button>
              </form>
            </div>
          `).join("")}
        </div>

      </section>
    `;
  }

  res.send(page(
    "Dashboard",
    `<section class="dashboard">
      <div class="dash-head">
        <div>
          <span class="eyebrow">VILLAIN / CONTROL ROOM</span>
          <h1>
            Welcome back,
            <em>${esc(req.session.user.username)}.</em>
          </h1>
          <p>
            Role: ${esc(req.session.user.role.toUpperCase())}
            · Review applications below.
          </p>
        </div>

        <form method="post" action="/logout">
          <button class="btn btn-quiet">Sign out</button>
        </form>
      </div>

      ${ownerTools}

      <div class="application-list">
        <div class="list-heading">
          <h2>Applications</h2>
          <span>${apps.length} total</span>
        </div>
        ${rows}
      </div>
    </section>`
  ));
});

// REVIEW APPLICATION
app.post("/review/:id", requireAuth, (req, res) => {
  const status = ["ACCEPTED", "REJECTED"].includes(req.body.status)
    ? req.body.status
    : "PENDING";

  db.prepare(`
    UPDATE applications
    SET status=?,note=?,reviewed_at=CURRENT_TIMESTAMP
    WHERE id=?
  `).run(
    status,
    String(req.body.note || "").slice(0, 250),
    req.params.id
  );

  res.redirect("/admin");
});

// ADD ADMIN
app.post("/admins/add", requireOwner, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password || password.length < 12) {
    return res.status(400).send(page(
      "Invalid admin",
      `<section class="form-wrap">
        <h1>Invalid admin details.</h1>
        <p>Password mesti sekurang-kurangnya 12 aksara.</p>
        <a class="btn" href="/admin">Back</a>
      </section>`
    ));
  }

  try {
    db.prepare(
      "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)"
    ).run(
      username.trim(),
      bcrypt.hashSync(password, 12),
      "admin"
    );
  } catch (e) {}

  res.redirect("/admin");
});

// REMOVE ADMIN
app.post("/admins/:id/remove", requireOwner, (req, res) => {
  db.prepare(
    "DELETE FROM users WHERE id=? AND role='admin'"
  ).run(req.params.id);

  res.redirect("/admin");
});

// ADD WHATSAPP CONTACT
app.post("/contacts/add", requireOwner, (req, res) => {
  db.prepare(
    "INSERT INTO contacts(label,whatsapp) VALUES(?,?)"
  ).run(
    String(req.body.label || "").slice(0, 60),
    String(req.body.whatsapp || "").slice(0, 30)
  );

  res.redirect("/admin");
});

// REMOVE WHATSAPP CONTACT
app.post("/contacts/:id/remove", requireOwner, (req, res) => {
  db.prepare(
    "DELETE FROM contacts WHERE id=?"
  ).run(req.params.id);

  res.redirect("/admin");
});

// VIEW SCREENSHOT
app.get("/proof/:id", requireAuth, (req, res) => {
  const a = db.prepare(
    "SELECT screenshot FROM applications WHERE id=?"
  ).get(req.params.id);

  if (!a) return res.sendStatus(404);

  res.sendFile(path.join(UPLOAD_DIR, a.screenshot));
});

// ERROR HANDLER
app.use((err, req, res, next) => {
  console.error(err);

  res.status(500).send(page(
    "Server error",
    `<section class="form-wrap">
      <h1>Something went wrong.</h1>
      <p>Cuba refresh halaman.</p>
      <a class="btn" href="/">Home</a>
    </section>`
  ));
});

app.listen(PORT, () => {
  console.log(`VILLAIN OPMEM running on ${PORT}`);
});
