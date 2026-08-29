import time
from main import scan_single_url, URLRequest

TEST_CASES = [
    # Obvious Safe
    {"url": "https://www.google.com", "expected": False, "category": "Obvious Safe"},
    {"url": "https://github.com", "expected": False, "category": "Obvious Safe"},
    {"url": "https://en.wikipedia.org/wiki/Main_Page", "expected": False, "category": "Obvious Safe"},
    
    # Obvious Phishing
    {"url": "http://104.236.189.178/login.php", "expected": True, "category": "Obvious Phishing"},
    {"url": "http://secure-update-account-verify.com/", "expected": True, "category": "Obvious Phishing"},
    {"url": "http://paypal-billing-issue.xyz/auth?session=123", "expected": True, "category": "Obvious Phishing"},
    
    # Tricky Safe (Edge Cases)
    {"url": "https://s3-us-west-2.amazonaws.com/my-secure-company-bucket/verify.html", "expected": False, "category": "Cloud False Positive"},
    {"url": "https://developer.apple.com/account/", "expected": False, "category": "Safe with Keywords"},
    {"url": "https://secure.chase.com/web/auth/dashboard", "expected": False, "category": "Safe with Keywords"},
    {"url": "https://bit.ly/3xyz789", "expected": False, "category": "Safe Shortlink"},
    {"url": "https://en.wikipedia.org/wiki/List_of_computer_security_certifications#Vendor-specific", "expected": False, "category": "Extremely Long Safe URL"},
    
    # Tricky Malicious (Edge Cases)
    {"url": "https://www.google.com/url?q=http://billing-update.com/login", "expected": True, "category": "Open Redirect / Spoof"},
    {"url": "http://bit.ly/login-auth-secure", "expected": True, "category": "Weaponized Shortlink"},
    {"url": "https://expired.badssl.com/", "expected": True, "category": "Legit Domain / Bad SSL"}
]

def run_evaluation():
    print(f"Starting rigorous evaluation of {len(TEST_CASES)} edge-case URLs...\n")
    
    results = []
    correct = 0
    
    for case in TEST_CASES:
        url = case["url"]
        expected = case["expected"]
        
        try:
            import json
            req = URLRequest(url=url)
            # The logic inside main.py extracts features, runs ML, and applies network heuristics
            response = scan_single_url(req)
            
            data = json.loads(response.body)
            
            is_phishing = data["is_phishing"]
            confidence = data["confidence"]
            flags = data["flags"]
            
            success = (is_phishing == expected)
            if success:
                correct += 1
                
            results.append({
                "url": url,
                "expected": expected,
                "actual": is_phishing,
                "confidence": confidence,
                "success": success,
                "category": case["category"],
                "flags": flags
            })
            print(f"[{'PASS' if success else 'FAIL'}] {url} -> Expected: {expected}, Got: {is_phishing} (Conf: {confidence*100:.1f}%)")
            
        except Exception as e:
            print(f"[ERROR] {url}: {e}")
            
    print(f"\nEvaluation Complete! Accuracy: {correct}/{len(TEST_CASES)} ({(correct/len(TEST_CASES))*100:.1f}%)")
    
    print("\n--- FAILURE ANALYSIS ---")
    failures = [r for r in results if not r["success"]]
    if not failures:
        print("Perfect score! No optimizations needed.")
    else:
        for f in failures:
            print(f"Category: {f['category']}")
            print(f"URL: {f['url']}")
            print(f"Flags Triggered: {f['flags']}")
            print("-" * 30)

if __name__ == "__main__":
    run_evaluation()
