import pandas as pd
import xgboost as xgb
import time
from extractor import URLExtractor
from sklearn.metrics import classification_report, accuracy_score

def run_cross_validation():
    print("Loading Malicious URL v3.csv...")
    df = pd.read_csv('Malicious URL v3.csv')
    
    print(f"Total dataset size: {len(df)} rows.")
    
    # We only care about benign (0) vs malicious (1)
    # The dataset has 'benign', 'phishing', 'defacement', 'malware'
    # We will map 'benign' to 0, and all others to 1
    df['label'] = df['type'].apply(lambda x: 0 if x == 'benign' else 1)
    
    # To keep extraction time under 30 seconds, we will randomly sample up to 50,000 URLs
    sample_size = min(50000, len(df))
    print(f"Sampling {sample_size} URLs for efficient ML cross-validation...")
    df = df.sample(n=sample_size, random_state=42).reset_index(drop=True)
    
    print("Extracting pure ML structural features (skipping DNS/SSL for speed)...")
    start_time = time.time()
    
    features_list = []
    for index, row in df.iterrows():
        try:
            ext = URLExtractor(str(row['url']))
            feats = ext.get_features(include_network=False)
            features_list.append(feats)
        except Exception:
            df.drop(index, inplace=True)
            continue
            
    print(f"Extraction complete in {time.time() - start_time:.2f} seconds.")
    
    print("Loading trained XGBoost model...")
    model = xgb.XGBClassifier()
    model.load_model("phishing_model.json")
    
    feature_names = [
        "url_length", "domain_length", "path_length", "subdomain_count",
        "special_char_count", "digit_count", "has_https", "has_login",
        "has_verify", "has_secure", "has_account", "has_banking",
        "has_admin", "has_ip"
    ]
    
    X = pd.DataFrame(features_list, columns=feature_names)
    y = df['label']
    
    print("Scoring on unseen dataset...")
    y_pred = model.predict(X)
    
    acc = accuracy_score(y, y_pred)
    print(f"\n--- Cross-Validation Results ---")
    print(f"Raw ML Accuracy: {acc * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y, y_pred, target_names=['Safe (0)', 'Malicious (1)']))

if __name__ == "__main__":
    run_cross_validation()
