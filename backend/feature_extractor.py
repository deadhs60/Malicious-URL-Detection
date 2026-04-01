import re
import socket
import tldextract
import whois
from datetime import datetime

def is_domain_valid(url):
    try:
        ext = tldextract.extract(url)
        domain = ext.domain + "." + ext.suffix

        socket.gethostbyname(domain)
        return True
    except:
        return False

def extract_features(url):
    features = []
    features.append(len(url))
    features.append(1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0)
    features.append(url.count('-'))
    features.append(url.count('@'))
    features.append(1 if url.startswith("https") else 0)
    features.append(url.count('.'))
    return features

def get_domain_info(url):
    ext = tldextract.extract(url)
    domain = ext.domain + "." + ext.suffix

    info = {
        "domain": domain,
        "ip": "N/A",
        "age": "Unknown"
    }

    # Get IP
    try:
        info["ip"] = socket.gethostbyname(domain)
    except:
        pass

    # Get domain age
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age_days = (datetime.now() - creation_date).days
            info["age"] = f"{age_days} days"
    except:
        pass

    return info

def rule_based_analysis(url):
    score = 0
    reasons = []
    url_lower = url.lower()

    ext = tldextract.extract(url)
    subdomain = ext.subdomain      # e.g. gmail.ai.in...
    domain = ext.domain           # e.g. google
    suffix = ext.suffix           # e.g. com

    full_domain = domain + "." + suffix

    #full_domain = ext.domain + "." + ext.suffix   # real domain

    # 🔴 1. IP Address (strong signal)
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        if not any(local in url for local in ["192.168", "127.0.0.1", "10."]):
            score += 3
            reasons.append("Uses public IP address")

    # 🔴 2. Too many subdomains (IMPORTANT)
    if len(ext.subdomain.split('.')) > 3:
        score += 2
        reasons.append("Too many subdomains")

    # 🔴 3. Brand misuse (CRITICAL FIX)
    brands = ["google", "facebook", "amazon", "microsoft", "gmail", "yahoo"]

    # ONLY check inside subdomain
    for brand in brands:
        if brand in subdomain and brand != domain:
            score += 3
            reasons.append(f"Brand '{brand}' used in subdomain (possible phishing)")

    # 🟠 4. Suspicious keywords (weak signal)
    keywords = ["login", "verify", "update", "bank", "secure"]
    if any(k in url_lower for k in keywords):
        score += 1
        reasons.append("Contains suspicious keywords")

    # 🟠 5. Very long URL
    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    return score, reasons
