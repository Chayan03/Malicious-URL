# Reload Trigger 5
from fastapi import FastAPI, UploadFile, File, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
import xgboost as xgb
import pandas as pd
import numpy as np
import io
import os

from extractor import URLExtractor

app = FastAPI(title="PhishGuard ML", version="1.0.0")

# Setup templates and static directory
os.makedirs("templates", exist_ok=True)
os.makedirs("static", exist_ok=True)
templates = Jinja2Templates(directory="templates")
# Mount static files if needed for custom css/js
app.mount("/static", StaticFiles(directory="static"), name="static")

# Load model
model = xgb.XGBClassifier()
MODEL_PATH = "phishing_model.json"

if os.path.exists(MODEL_PATH):
    model.load_model(MODEL_PATH)
    print(f"Model loaded successfully from {MODEL_PATH}")
else:
    print(f"Warning: Model file {MODEL_PATH} not found. Please run train.py first.")

class URLRequest(BaseModel):
    url: str

def predict_url(url: str):
    # Extract features
    extractor = URLExtractor(url)
    features_dict = extractor.get_features()
    flags = extractor.get_flags()
    
    # Model expects specific feature order:
    feature_names = [
        'url_length',
        'domain_length',
        'path_length',
        'subdomain_count',
        'special_char_count',
        'digit_count',
        'has_https',
        'has_login',
        'has_verify',
        'has_secure',
        'has_account',
        'has_banking',
        'has_admin',
        'has_ip'
    ]
    
    # We strip the network features from the ML payload because the model was trained strictly on string semantics
    ml_features = {k: features_dict[k] for k in feature_names}
    
    # Create DataFrame for prediction to retain feature names
    feature_df = pd.DataFrame([ml_features], columns=feature_names)
    
    # Enterprise Domain Allowlist
    from urllib.parse import urlparse
    import re
    parsed = urlparse(url if url.startswith("http") else "http://" + url)
    domain = parsed.netloc.lower()
    
    TRUSTED_ROOTS = [
        'google.com', 'github.com', 'wikipedia.org', 'apple.com', 'chase.com', 
        'amazonaws.com', 'amazon.com', 'kaggle.com', 'microsoft.com', 
        'linkedin.com', 'reddit.com', 'stackoverflow.com', 'youtube.com'
    ]
    is_trusted = any(domain == root or domain.endswith('.' + root) for root in TRUSTED_ROOTS)
    
    # Revoke trust if it's an open redirect (e.g. google.com/url?q=http://malware.com)
    is_open_redirect = bool(re.search(r'[?&](q|url|redirect|next|return_to|dest)=https?://', url.lower()))
    if is_trusted and is_open_redirect:
        is_trusted = False
    
    # Predict
    try:
        SHORTENERS = ['bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly']
        is_shortener = any(domain == s for s in SHORTENERS)
        
        if is_trusted:
            # Bypass ML for highly trusted corporate infrastructure
            final_phishing_prob = 0.01 
            is_phishing = False
        elif is_shortener:
            # Shortlinks break structural ML because they mask the real URL.
            # We flag them heuristically based on keywords instead.
            has_bad_keyword = any(k in url.lower() for k in ['login', 'verify', 'secure', 'account', 'banking', 'admin'])
            if has_bad_keyword:
                final_phishing_prob = 0.95
                is_phishing = True
            else:
                final_phishing_prob = 0.40 # Suspicious, but not outright phishing
                is_phishing = False
        else:
            # Base ML probability
            prob_phishing = float(model.predict_proba(feature_df)[0][1])
            
            # Real-time Network Overrides
            critical_override = None
            for flag in flags:
                if "Domain does not resolve" in flag:
                    critical_override = 0.99 
                elif "Invalid, missing, or untrusted SSL" in flag:
                    critical_override = 0.95 
                    
            if critical_override is not None:
                final_phishing_prob = critical_override
            else:
                final_phishing_prob = prob_phishing
            
            is_phishing = final_phishing_prob >= 0.50
        confidence = final_phishing_prob if is_phishing else (1.0 - final_phishing_prob)
        
    except Exception as e:
        # Fallback if model not loaded
        is_phishing = len(flags) > 0
        confidence = 0.0
        print(f"Prediction error (model might not be loaded): {e}")

    # Calculate UI Threat Vectors (0-100 scale) for Radar Chart
    vectors = {
        "lexical": 0,
        "structural": 0,
        "obfuscation": 0,
        "network": 100
    }
    
    # Lexical (Keywords)
    kw_count = (ml_features['has_login'] + ml_features['has_verify'] + 
                ml_features['has_secure'] + ml_features['has_account'] + 
                ml_features['has_banking'] + ml_features['has_admin'])
    vectors["lexical"] = min(100, kw_count * 50)
    
    # Structural (Length, Subdomains)
    url_len = ml_features['url_length']
    subdomains = ml_features['subdomain_count']
    struct_score = (url_len / 100.0 * 30) + (subdomains * 20)
    vectors["structural"] = min(100, int(struct_score))
    
    # Obfuscation (IP, Special Chars, Digits)
    spec_chars = ml_features['special_char_count']
    has_ip = ml_features['has_ip']
    digits = ml_features['digit_count']
    obf_score = (has_ip * 80) + (spec_chars * 10) + (digits * 2)
    vectors["obfuscation"] = min(100, int(obf_score))
    
    # Network Trust
    critical_override = None
    for flag in flags:
        if "Domain does not resolve" in flag or "Invalid, missing, or untrusted SSL" in flag:
            critical_override = 0.99
            
    if critical_override is not None:
        vectors["network"] = 0
        
    if is_trusted:
        vectors["lexical"] = 0
        vectors["structural"] = 0
        vectors["obfuscation"] = 0
        vectors["network"] = 100
        
    return {
        "url": str(url),
        "is_phishing": bool(is_phishing),
        "confidence": float(confidence),
        "flags": [str(f) for f in flags],
        "threat_vectors": {k: int(v) for k, v in vectors.items()},
        "raw_features": {k: float(v) for k, v in ml_features.items()}
    }

@app.get("/", response_class=HTMLResponse)
def serve_frontend(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.post("/api/scan-url")
def scan_single_url(req: URLRequest):
    result = predict_url(req.url)
    return JSONResponse(content=result)



if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
