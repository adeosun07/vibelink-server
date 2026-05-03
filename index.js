import express from "express";
import dotenv from "dotenv";
import pool from "./db.js";
import { authenticateToken } from "./middleware/authenticateToken.js";
import { generateAccessToken, generateRefreshToken } from "./utils/jwt.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

dotenv.config();

const app = express();
const PORT = 3000;
const saltRounds = 10;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.post("/auth/signup", async (req, res) => {
  const { username, password, email } = req.body;

  if (!username || !password || !email) {
    return res.status(422).json({ error: "All fields are required" });
  }

  try {
    const check = await pool.query(
      "SELECT 1 FROM users WHERE email = $1 OR username = $2",
      [email, username],
    );

    if (check.rows.length > 0) {
      return res.status(200).json({
        error: "Username or Email may be taken, please choose another",
      });
    }

    const hashedPassword = await bcrypt.hash(password, saltRounds);

    const result = await pool.query(
      "INSERT INTO users (username, password_hash, email) VALUES ($1, $2, $3) RETURNING id, username, email",
      [username, hashedPassword, email],
    );

    res.status(201).json({
      message: "User created successfully",
      user: result.rows[0],
    });
  } catch (error) {
    res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/auth/login", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(422).json({ error: "Username or password is missing" });
  }

  try {
    const result = await pool.query("SELECT * FROM users WHERE username = $1", [
      username,
    ]);
    if (result.rows.length === 0) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    const user = result.rows[0];
    const isMatch = await bcrypt.compare(password, user.password_hash);

    if (!isMatch) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    const storeToken = await pool.query(
      "INSERT INTO refresh_tokens (user_id, token) VALUES ($1, $2) RETURNING *",
      [user.id, refreshToken],
    );

    res.status(200).json({
      message: "Login successful",
      accessToken,
      refreshToken,
    });
  } catch (error) {
    res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/auth/refreshToken", authenticateToken, async (req, res) => {
  const oldRefreshToken = req.body.refreshToken;

  if (!oldRefreshToken) {
    return res.status(401).json({ error: "Refresh token missing" });
  }

  const checkStored = await pool.query(
    "SELECT * FROM refresh_tokens WHERE token = $1",
    [oldRefreshToken],
  );

  if (checkStored.rowCount === 0) {
    return res.status(403).json({ error: "Invalid refresh token" });
  }

  try {
    const decoded = jwt.verify(oldRefreshToken, process.env.REFRESH_SECRET);

    const userPayload = {
      id: decoded.id,
      username: decoded.username,
      email: decoded.email,
    };
    const newAccessToken = generateAccessToken(userPayload);
    const newRefreshToken = generateRefreshToken(userPayload);

    const response = await pool.query(
      "UPDATE refresh_tokens SET token = $1 WHERE token = $2",
      [newRefreshToken, oldRefreshToken],
    );

    const accessToken = newAccessToken;
    const refreshToken = newRefreshToken;

    return res.status(200).json({
      message: "Token refreshed successfully",
      accessToken,
      refreshToken,
    });
  } catch (error) {
    res.status(403).json({ error: "Invalid refresh token" });
  }
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
