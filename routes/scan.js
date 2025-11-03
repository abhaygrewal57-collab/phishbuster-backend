import express from "express";
import { scanUrl } from "../controllers/scanController.js";

const router = express.Router();

router.post("/scan", scanUrl);

export default router;
