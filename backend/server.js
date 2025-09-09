const express = require("express");
const cors = require("cors");
const multer = require("multer");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json());
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

const SECRET_KEY = "supersecret"; // ⚠️ change to env var in real app

// in-memory database
let users = [];         // { id, username, passwordHash }
let diaryEntries = {};  // { userId: { date: { text, image } } }

// === File upload setup ===
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads/"),
  filename: (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname)),
});
const upload = multer({ storage });

// === Middleware: Authenticate Token ===
function authMiddleware(req, res, next) {
  const token = req.headers["authorization"];
  if (!token) return res.status(401).json({ message: "No token provided" });

  try {
    const decoded = jwt.verify(token.split(" ")[1], SECRET_KEY);
    req.userId = decoded.id;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid token" });
  }
}

// === Auth Routes ===
app.post("/register", async (req, res) => {
  const { username, password } = req.body;
  if (users.find((u) => u.username === username)) {
    return res.status(400).json({ message: "User already exists" });
  }
  const passwordHash = await bcrypt.hash(password, 10);
  const newUser = { id: users.length + 1, username, passwordHash };
  users.push(newUser);
  res.json({ message: "Registered successfully" });
});

app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  const user = users.find((u) => u.username === username);
  if (!user) return res.status(400).json({ message: "User not found" });

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) return res.status(400).json({ message: "Wrong password" });

  const token = jwt.sign({ id: user.id }, SECRET_KEY, { expiresIn: "1d" });
  res.json({ token });
});

// === Diary Routes (Protected) ===
app.post("/entries", authMiddleware, upload.single("image"), (req, res) => {
  const { date, text } = req.body;
  const image = req.file ? req.file.filename : null;

  if (!diaryEntries[req.userId]) diaryEntries[req.userId] = {};
  diaryEntries[req.userId][date] = { text, image };

  res.json({ success: true, entry: diaryEntries[req.userId][date] });
});

app.get("/entries/:date", authMiddleware, (req, res) => {
  const { date } = req.params;
  const entry = diaryEntries[req.userId]?.[date];
  if (!entry) return res.status(404).json({ message: "No entry" });
  res.json(entry);
});

app.listen(5000, () => console.log("✅ Backend running on http://localhost:5000"));
