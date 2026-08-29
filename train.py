import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.metrics import accuracy_score, classification_report
import os
import random
import time

from extractor import URLExtractor

DATASET_PATH = "raw_urls.csv"
MODEL_PATH = "phishing_model.json"

REAL_DATASET_URL = "https://raw.githubusercontent.com/saran-pt/phishing-site-detection/master/phishing_site_urls.csv"

def train_model():
    print(f"Downloading Kaggle URL dataset from {REAL_DATASET_URL}...")
    df1 = pd.read_csv(REAL_DATASET_URL)
    # Map labels: bad -> 1, good -> 0
    df1['label'] = df1['Label'].map({'bad': 1, 'good': 0})
    df1 = df1[['URL', 'label']].rename(columns={'URL': 'url'})
    
    print("Loading malicious_phish.csv...")
    df2 = pd.read_csv('malicious_phish.csv')
    # Map labels: benign -> 0, others -> 1
    df2['label'] = df2['type'].apply(lambda x: 0 if x == 'benign' else 1)
    df2 = df2[['url', 'label']]
    
    print("Merging datasets...")
    df = pd.concat([df1, df2], ignore_index=True)
    # Drop duplicates
    df = df.drop_duplicates(subset=['url']).reset_index(drop=True)
    
    print(f"Total Master Dataset size: {len(df)} unique rows. Training on the FULL dataset (this may take 2-3 minutes)...")
    
    print("Running URLExtractor pipeline to build feature matrix...")
    start_time = time.time()
    
    features_list = []
    for index, row in df.iterrows():
        try:
            ext = URLExtractor(str(row['url']))
            # We skip network checks (DNS/SSL) during bulk training to avoid hours of latency.
            # The model will focus on the structural and NLP features.
            feats = ext.get_features(include_network=False)
            
            # Keep track of valid indices so we can align 'y'
            features_list.append(feats)
        except Exception as e:
            # Drop the row from df so y aligns
            df.drop(index, inplace=True)
            continue
        
    print(f"Extraction complete in {time.time() - start_time:.2f} seconds.")
    
    X = pd.DataFrame(features_list)
    y = df['label']
    
    print("\nFeature matrix shape:", X.shape)
    print("Features extracted:", list(X.columns))
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print("\nFine-tuning XGBoost Classifier using GridSearchCV...")
    base_model = xgb.XGBClassifier(use_label_encoder=False, eval_metric="logloss", random_state=42)
    
    param_grid = {
        'n_estimators': [100, 200],
        'max_depth': [5, 7],
        'learning_rate': [0.1, 0.2]
    }
    
    grid_search = GridSearchCV(
        estimator=base_model,
        param_grid=param_grid,
        scoring='accuracy',
        cv=3,
        n_jobs=-1,
        verbose=1
    )
    
    grid_search.fit(X_train, y_train)
    
    print(f"\nBest Hyperparameters Found: {grid_search.best_params_}")
    model = grid_search.best_estimator_
    
    y_pred = model.predict(X_test)
    
    print("\n--- Model Performance ---")
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Phishing (1)"]))
    
    model.save_model(MODEL_PATH)
    print(f"Training complete! Model saved to {MODEL_PATH}")

if __name__ == "__main__":
    train_model()
