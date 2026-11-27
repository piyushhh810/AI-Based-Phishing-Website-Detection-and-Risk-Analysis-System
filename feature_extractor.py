
import re
import math
import socket
import urllib.request
from urllib.parse import urlparse
from typing import Dict, Any, List, Tuple, Optional

# Target tech/financial brands
POPULAR_BRANDS = [
    "paypal", "google", "apple", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "twitter", "linkedin", "chase", "wellsfargo", "bankofamerica",
    "binance", "coinbase", "metamask", "dropbox", "adobe", "spotify", "steam",
    "ebay", "walmart", "target", "dhl", "fedex", "usps", "icloud", "outlook",
    "yahoo", "gmail", "whatsapp", "telegram", "tiktok"
]

# Illegal Betting, Gambling, Casino, Satta & Scam Brands (Global & India specific)
BETTING_SCAM_BRANDS = [
    "parimatch", "1xbet", "dafabet", "stake", "lotus365", "fairplay", "mostbet",
    "melbet", "megapari", "bet365", "bwin", "winzo", "aviator", "satta", "matka",
    "colorprediction", "96in", "cricketbet", "taskearn", "telegramvip", "iplwin",
    "9kboss", "9kwin", "777boss", "888casino", "k9win", "win365", "bossmatka",
    "luckyspin", "teenpatti", "rummycircle", "jungleerummy", "bigcash"
]

# Sensitive/suspicious keywords often found in phishing lure pages
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "update", "secure",
    "security", "banking", "webscr", "wallet", "claim", "bonus", "confirm",
    "confirmation", "password", "authenticate", "billing", "recover", "support",
    "service", "re-activate", "free", "gift", "reward", "prize"
]

# Gambling, Illegal Betting & Casino Lure Keywords
GAMBLING_SCAM_KEYWORDS = [
    "bet", "betting", "casino", "aviator", "satta", "matka", "jackpot", "spin",
    "earn", "task", "recharge", "predict", "lottery", "roulette", "poker", "playwin",
    "boss", "slot", "rummy", "teenpatti", "9k", "777", "888", "365"
]

# Suspicious TLDs
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "zip", "mov", "cc", "ru", "country", "stream", "download", "racing",
    "fit", "surf", "casa", "icu", "monster", "rest", "buzz", "vip", "app", "bet", "club"
}

# Known URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "ow.ly", "tiny.cc", "rb.gy", "cutt.ly", "shorturl.at", "v.gd"
}

def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon Entropy of a string to detect randomized obfuscation or DGA."""
    if not text:
        return 0.0
    prob = [float(text.count(c)) / len(text) for c in set(text)]
    entropy = -sum([p * math.log2(p) for p in prob])
    return round(entropy, 4)

def check_ip_in_hostname(hostname: str) -> int:
    """Checks if hostname is an IPv4 or IPv6 address or hexadecimal IP."""
    ipv4_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    hex_ip_pattern = r"^0x[0-9a-fA-F]+\."
    
    if re.match(ipv4_pattern, hostname) or re.match(hex_ip_pattern, hostname):
        return 1
    if ":" in hostname and re.search(r"[0-9a-fA-F]{1,4}:", hostname):
        return 1
    return 0

def detect_gambling_and_scam_patterns(hostname: str) -> Tuple[int, Optional[str]]:
    """
    Detects online casino, betting, satta, and gambling domain patterns (e.g. 9kboss, 9kwin, 777boss, win365, parimatchs123).
    """
    hostname_lower = hostname.lower()
    
    # 1. Exact match against known betting brands
    for brand in BETTING_SCAM_BRANDS:
        if brand in hostname_lower:
            return 1, brand

    # 2. Regex pattern for betting/casino prefixes/suffixes (e.g. 9k + boss, 777 + casino, 888 + win)
    gambling_regex = re.compile(
        r"(\d+k|\d{3,4})?(boss|win|bet|casino|slot|satta|matka|play|rummy|teenpatti|jackpot)(\d+)?",
        re.IGNORECASE
    )
    
    if ("windows" in hostname_lower or "player" in hostname_lower or "google" in hostname_lower):
        return 0, None

    if gambling_regex.search(hostname_lower):
        match = gambling_regex.search(hostname_lower).group(0)
        if len(match) >= 3:
            return 1, match

    return 0, None

def check_isp_reachability(hostname: str, raw_url: str) -> Dict[str, Any]:
    """
    Checks if a domain/URL is reachable or blocked by ISP/DNS sinkhole.
    """
    if not hostname:
        return {"status": "UNREACHABLE", "code": None, "reason": "Invalid Hostname"}
        
    try:
        ip_address = socket.gethostbyname(hostname)
        dns_resolved = True
    except Exception:
        dns_resolved = False
        ip_address = None

    if not dns_resolved:
        return {
            "status": "BLOCKED_OR_UNREACHABLE",
            "is_blocked": True,
            "ip": None,
            "code": "DNS_FAILED",
            "reason": "DNS resolution failed or blocked at ISP DNS sinkhole level."
        }

    try:
        req = urllib.request.Request(
            raw_url if raw_url.startswith("http") else "http://" + raw_url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        )
        with urllib.request.urlopen(req, timeout=2.0) as response:
            status_code = response.getcode()
            response_url = response.geturl().lower()
            
            if any(block_sig in response_url for block_sig in ["block", "dot.gov.in", "airtel", "jio", "trai"]):
                return {
                    "status": "ISP_BLOCKED",
                    "is_blocked": True,
                    "ip": ip_address,
                    "code": status_code,
                    "reason": "Redirected to ISP Government Block page."
                }

            return {
                "status": "REACHABLE",
                "is_blocked": False,
                "ip": ip_address,
                "code": status_code,
                "reason": f"Active & accessible on local network (HTTP {status_code})."
            }
    except urllib.error.HTTPError as e:
        if e.code == 451:
            return {
                "status": "ISP_BLOCKED",
                "is_blocked": True,
                "ip": ip_address,
                "code": 451,
                "reason": "Blocked by ISP / Government Order (HTTP 451 Unavailable for Legal Reasons)."
            }
        return {
            "status": "REACHABLE",
            "is_blocked": False,
            "ip": ip_address,
            "code": e.code,
            "reason": f"Server responded with HTTP {e.code}."
        }
    except Exception:
        return {
            "status": "UNREACHABLE",
            "is_blocked": False,
            "ip": ip_address,
            "code": "TIMEOUT",
            "reason": "Connection timed out or host unreachable."
        }

def extract_features(raw_url: str, skip_isp: bool = False) -> Dict[str, Any]:
    """
    Extracts 25+ lexical, domain, entropy, brand-spoofing, and illegal betting/scam features.
    Set skip_isp=True during dataset generation to skip slow network/DNS calls.
    """
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        parsed_url = urlparse("http://" + url)
    else:
        parsed_url = urlparse(url)
    
    hostname = parsed_url.hostname or ""
    path = parsed_url.path or ""
    query = parsed_url.query or ""
    scheme = parsed_url.scheme.lower()
    
    url_length = len(url)
    hostname_length = len(hostname)
    path_length = len(path)
    query_length = len(query)
    
    count_dots = url.count(".")
    count_hyphens = url.count("-")
    count_at = url.count("@")
    count_question_mark = url.count("?")
    count_equal = url.count("=")
    count_slash = url.count("/")
    count_percent = url.count("%")
    count_digits = sum(c.isdigit() for c in url)
    digit_ratio = round(count_digits / max(url_length, 1), 4)
    
    has_ip = check_ip_in_hostname(hostname)
    is_https = 1 if scheme == "https" else 0
    has_port = 1 if parsed_url.port is not None else 0
    
    domain_parts = hostname.split(".") if hostname else []
    tld = domain_parts[-1].lower() if len(domain_parts) > 1 else ""
    suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    
    is_shortened = 1 if hostname.lower() in SHORTENER_DOMAINS else 0
    
    if len(domain_parts) > 2:
        subdomain_count = len(domain_parts) - 2
    else:
        subdomain_count = 0
        
    domain_entropy = calculate_shannon_entropy(hostname)
    path_entropy = calculate_shannon_entropy(path)
    
    main_domain = domain_parts[-2].lower() if len(domain_parts) >= 2 else hostname.lower()
    
    brand_spoof_detected = 0
    detected_brand = None
    for brand in POPULAR_BRANDS:
        if brand in url.lower():
            if brand != main_domain:
                brand_spoof_detected = 1
                detected_brand = brand
                break

    gambling_pattern_detected, matched_gambling_brand = detect_gambling_and_scam_patterns(hostname)
                
    url_lower = url.lower()
    keyword_risk_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)
    gambling_scam_keyword_count = sum(1 for kw in GAMBLING_SCAM_KEYWORDS if kw in url_lower)
    
    double_slash_in_path = 1 if "//" in path else 0
    hex_obfuscation = 1 if "%" in url or "0x" in url else 0

    features = {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "path_length": path_length,
        "query_length": query_length,
        "count_dots": count_dots,
        "count_hyphens": count_hyphens,
        "count_at": count_at,
        "count_question_mark": count_question_mark,
        "count_equal": count_equal,
        "count_slash": count_slash,
        "count_percent": count_percent,
        "count_digits": count_digits,
        "digit_ratio": digit_ratio,
        "has_ip": has_ip,
        "is_https": is_https,
        "has_port": has_port,
        "suspicious_tld": suspicious_tld,
        "is_shortened": is_shortened,
        "subdomain_count": subdomain_count,
        "domain_entropy": domain_entropy,
        "path_entropy": path_entropy,
        "brand_spoof_detected": brand_spoof_detected,
        "keyword_risk_count": keyword_risk_count,
        "double_slash_in_path": double_slash_in_path,
        "hex_obfuscation": hex_obfuscation
    }

    features["gambling_pattern_detected"] = gambling_pattern_detected
    features["gambling_scam_keyword_count"] = gambling_scam_keyword_count

    # Skip ISP check during dataset generation (network calls are too slow for bulk training)
    if skip_isp:
        isp_reachability = {"status": "SKIPPED", "is_blocked": False, "ip": None, "code": None, "reason": "Skipped during training."}
    else:
        isp_reachability = check_isp_reachability(hostname, url)
    
    metadata = {
        "raw_url": raw_url,
        "hostname": hostname,
        "path": path,
        "scheme": scheme,
        "tld": tld,
        "detected_brand": detected_brand,
        "detected_betting_brand": matched_gambling_brand,
        "detected_keywords": [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower],
        "detected_scam_keywords": [kw for kw in GAMBLING_SCAM_KEYWORDS if kw in url_lower],
        "gambling_pattern": bool(gambling_pattern_detected),
        "isp_reachability": isp_reachability
    }
    
    return {"features": features, "metadata": metadata}

FEATURE_KEYS = [
    "url_length", "hostname_length", "path_length", "query_length",
    "count_dots", "count_hyphens", "count_at", "count_question_mark",
    "count_equal", "count_slash", "count_percent", "count_digits",
    "digit_ratio", "has_ip", "is_https", "has_port", "suspicious_tld",
    "is_shortened", "subdomain_count", "domain_entropy", "path_entropy",
    "brand_spoof_detected", "keyword_risk_count", "double_slash_in_path",
    "hex_obfuscation",
    # Illegal gambling / betting / casino features (were extracted but missing from ML vector)
    "gambling_pattern_detected", "gambling_scam_keyword_count"
]

def features_to_vector(features_dict: Dict[str, Any]) -> List[float]:
    return [float(features_dict[key]) for key in FEATURE_KEYS]
