import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const { ACCESS_SECRET, REFRESH_SECRET } = process.env;

export const generateAccessToken = (user) => {
  return jwt.sign(user, ACCESS_SECRET, { expiresIn: "10m" });
};

export const generateRefreshToken = (user) => {
  return jwt.sign(user, REFRESH_SECRET, { expiresIn: "7d" });
};