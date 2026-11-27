import random
import pandas as pd
from feature_extractor import extract_features, FEATURE_KEYS

LEGITIMATE_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com", "wikipedia.org",
    "yahoo.com", "reddit.com", "netflix.com", "microsoft.com", "instagram.com",
    "twitter.com", "linkedin.com", "github.com", "apple.com", "spotify.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com", "stackoverlow.com",
    "medium.com", "nytimes.com", "bbc.com", "cnn.com", "adobe.com", "dropbox.com",
    "zoom.us", "salesforce.com", "ebay.com", "walmart.com", "target.com"
]

LEGITIMATE_PATHS = [
    "", "/", "/about", "/contact", "/search?q=security", "/products/view?id=1024",
    "/blog/2026/09/ai-updates", "/help/article/592", "/dashboard", "/docs/guide",
    "/settings/profile", "/login", "/register", "/download/latest"
]

PHISHING_BRANDS = [
    "paypal", "google", "apple", "microsoft", "chase", "wellsfargo", "amazon",
    "binance", "netflix", "metamask", "icloud", "bankofamerica", "coinbase"
]

PHISHING_TLDS = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "cc", "ru", "icu"]

PHISHING_SUBDOMAINS = [
    "account-update", "verify-login", "security-check", "webscr-login",
    "wallet-connect", "claim-bonus", "confirm-identity", "billing-support",
    "service-reactivate", "auth-portal"
]

RANDOM_DOMAINS = [
    "sec-srv92", "auth-node8", "login-check24", "verif-user-pass",
    "secure-banking-gate", "update-info-portal", "claim-reward-now"
]

# Illegal Gambling / Betting / Casino / Satta domains for training
GAMBLING_SCAM_DOMAINS = [
    "9kboss", "9kwin", "777boss", "888casino", "k9win", "win365",
    "lotus365", "fairplay247", "mostbet", "melbet", "megapari", "1xbet",
    "parimatch", "dafabet", "bossmatka", "sattaresult", "matkaplay",
    "colorprediction", "aviatorwin", "betcasino", "jackpotslot", "spinwin",
    "taskearn", "telegramvip", "iplwin", "luckyspin", "teenpatti365"
]

GAMBLING_SCAM_TLDS = ["xyz", "top", "cc", "vip", "club", "bet", "in", "online", "live", "app"]

GAMBLING_PATHS = [
    "/register", "/signup", "/referral?ref=vip", "/earn-daily",
    "/casino/slot", "/bet/cricket", "/jackpot?bonus=999",
    "/aviator-game", "/prediction/color", "/recharge?agent=xyz",
    "/win-cash/spin", "/satta/result"
]

def generate_legitimate_url() -> str:
    domain = random.choice(LEGITIMATE_DOMAINS)
    path = random.choice(LEGITIMATE_PATHS)
    sub = "www." if random.random() > 0.3 else ""
    scheme = "https://" if random.random() > 0.1 else "http://"
    return f"{scheme}{sub}{domain}{path}"

def generate_gambling_scam_url() -> str:
    """Generates realistic illegal gambling/betting/casino/satta scam URLs for training."""
    pattern_type = random.choice([1, 2, 3, 4, 5])
    
    if pattern_type == 1:
        # Known brand + random suffix + scam TLD
        domain = random.choice(GAMBLING_SCAM_DOMAINS)
        suffix = str(random.randint(1, 999))
        tld = random.choice(GAMBLING_SCAM_TLDS)
        path = random.choice(GAMBLING_PATHS)
        url = f"http://{domain}{suffix}.{tld}{path}"
    elif pattern_type == 2:
        # Numeric gambling pattern: 9k/777/888 + boss/win/casino
        prefix = random.choice(["9k", "777", "888", "99", "365"])
        suffix = random.choice(["boss", "win", "casino", "bet", "slot"])
        tld = random.choice(GAMBLING_SCAM_TLDS)
        path = random.choice(GAMBLING_PATHS)
        url = f"http://{prefix}{suffix}.{tld}{path}"
    elif pattern_type == 3:
        # Satta/Matka with earn/predict keywords
        keyword = random.choice(["satta", "matka", "colorprediction", "aviator", "jackpot"])
        extra = random.choice(["result", "play", "game", "earn", "fast"])
        tld = random.choice(GAMBLING_SCAM_TLDS)
        path = random.choice(GAMBLING_PATHS)
        url = f"https://{keyword}-{extra}.{tld}{path}?ref={random.randint(1000,9999)}"
    elif pattern_type == 4:
        # Subdomain-based gambling
        domain = random.choice(GAMBLING_SCAM_DOMAINS)
        tld = random.choice(GAMBLING_SCAM_TLDS)
        sub = random.choice(["play", "vip", "win", "bonus", "earn"])
        path = random.choice(GAMBLING_PATHS)
        url = f"http://{sub}.{domain}.{tld}{path}"
    else:
        # Telegram/WhatsApp referral scam pattern
        keyword = random.choice(["earn", "task", "predict", "win", "bonus"])
        num = random.randint(100, 999)
        tld = random.choice(GAMBLING_SCAM_TLDS)
        path = f"/referral?agent=vip&earn={num}"
        url = f"http://telegram-{keyword}{num}.{tld}{path}"
    
    return url

def generate_phishing_url() -> str:
    pattern_type = random.choice([1, 2, 3, 4, 5])
    
    if pattern_type == 1:
        brand = random.choice(PHISHING_BRANDS)
        sub = random.choice(PHISHING_SUBDOMAINS)
        tld = random.choice(PHISHING_TLDS)
        rand_dom = random.choice(RANDOM_DOMAINS)
        url = f"http://{brand}.{sub}.{rand_dom}.{tld}/signin/index.php?ref={random.randint(1000, 9999)}"
    elif pattern_type == 2:
        ip = f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        brand = random.choice(PHISHING_BRANDS)
        url = f"http://{ip}/admin/{brand}-login/verify.html"
    elif pattern_type == 3:
        brand = random.choice(PHISHING_BRANDS)
        legit = random.choice(LEGITIMATE_DOMAINS)
        tld = random.choice(PHISHING_TLDS)
        url = f"http://{legit}@{brand}-update-account.{tld}/login?token=0x{random.randint(10000, 99999):x}"
    elif pattern_type == 4:
        rand_str = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=random.randint(15, 25)))
        tld = random.choice(PHISHING_TLDS)
        url = f"http://{rand_str}.{tld}/webscr?cmd=_login-run"
    else:
        brand = random.choice(PHISHING_BRANDS)
        url = f"http://www-{brand}-secure-login-account-update-verification.com/verify"
        
    return url

def generate_dataset(num_samples: int = 5000, output_file: str = "dataset.csv"):
    print(f"Generating synthetic dataset of {num_samples} URLs...")
    rows = []
    
    num_legit = num_samples // 2
    num_phish_total = num_samples - num_legit
    # 30% of phishing samples = illegal gambling/betting URLs
    num_gambling = int(num_phish_total * 0.30)
    num_phish = num_phish_total - num_gambling
    
    for _ in range(num_legit):
        url = generate_legitimate_url()
        feat_res = extract_features(url, skip_isp=True)
        row = feat_res["features"]
        row["url"] = url
        row["label"] = 0
        rows.append(row)
        
    for _ in range(num_phish):
        url = generate_phishing_url()
        feat_res = extract_features(url, skip_isp=True)
        row = feat_res["features"]
        row["url"] = url
        row["label"] = 1
        rows.append(row)

    # Illegal gambling/betting/casino URLs - labeled as phishing (label=1)
    for _ in range(num_gambling):
        url = generate_gambling_scam_url()
        feat_res = extract_features(url, skip_isp=True)
        row = feat_res["features"]
        row["url"] = url
        row["label"] = 1
        rows.append(row)
        
    random.shuffle(rows)
    df = pd.DataFrame(rows)
    
    cols = ["url"] + FEATURE_KEYS + ["label"]
    df = df[cols]
    
    df.to_csv(output_file, index=False)
    print(f"Dataset saved: {len(df)} total | {num_legit} legit | {num_phish} phishing | {num_gambling} gambling/illegal URLs")
    return df

if __name__ == "__main__":
    generate_dataset()
