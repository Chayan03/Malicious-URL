# PhishGuard ML: Hybrid Phishing Detection Engine

A production-grade, real-time phishing URL detection microservice built with **Python, FastAPI, XGBoost, and Chart.js**.

Unlike standard machine learning tutorials, this project solves the "Out-of-Distribution" Dataset Bias problem (false positives on complex enterprise URLs) by combining a highly tuned Machine Learning model with a heuristic allowlist and live network validation.

## 🚀 Architecture Highlights

1. **Massive Data Pipeline**: The model was trained on a 1.2 Million row master dataset aggregated from Kaggle and open-source intelligence feeds.
2. **Custom Feature Engineering**: `extractor.py` translates raw web strings into a 14-dimensional mathematical tensor (Lexical Threat, Structural Anomaly, Obfuscation vectors).
3. **Hybrid Decision Engine**: 
   - *Heuristic Layer*: Enterprise Allowlist prevents false positives on complex domains (e.g., AWS S3, GitHub, Kaggle).
   - *ML Layer*: XGBoost structural engine hunts for anomalies in unknown domains.
   - *Network Layer*: Live DNS/SSL validation dynamically overrides predictions in the event of an untrusted certificate.
4. **"AI X-Ray" Dashboard**: A premium, glassmorphism UI built with Tailwind CSS and Chart.js that cracks open the XGBoost "black box" and visualizes exactly *why* the AI flagged a URL via interactive Radar Charts and SVG Gauges.

## 💻 Local Setup Guide

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Launch the FastAPI Server
The pre-trained XGBoost model (`phishing_model.json`) is included. You do not need to download the 1.2M row CSV files to run the inference engine.
```bash
uvicorn main:app --reload
```
Navigate to `http://localhost:8000` to view the interactive dashboard.

*(Optional) Retrain the Model: If you have the raw CSV datasets locally, you can run `python train.py` to regenerate the model.*

---

## ☁️ 1-Click Deployment Guide

This application is designed for zero-config deployment to platforms like **Render**, **Railway**, or **Heroku**.

1. Connect your GitHub repository to your hosting provider.
2. Configure the deployment settings:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `uvicorn main:app --host 0.0.0.0 --port $PORT`
3. Deploy! The provider will automatically serve the FastAPI backend and the Chart.js frontend.
