from flask import Flask, render_template, request
from urllib.parse import urlparse
import socket, ssl, datetime, re, ipaddress

app = Flask(__name__)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly"}
SUSPICIOUS_WORDS = {"login", "verify", "update", "secure", "account", "banking", "password",
                    "confirm", "wallet", "free", "gift", "prize", "urgent"}

def normalize_url(value):
    value = value.strip()
    if not value:
        return None
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return parsed

def analyze_url(value):
    parsed = normalize_url(value)
    if not parsed:
        return {"error": "Enter a valid HTTP or HTTPS URL, such as https://example.com"}

    host = parsed.hostname.lower().rstrip(".")
    score, findings = 0, []
    def flag(points, message):
        nonlocal score
        score += points
        findings.append(message)

    if parsed.scheme != "https":
        flag(20, "The address uses HTTP instead of encrypted HTTPS.")
    else:
        findings.append("HTTPS is used; this encrypts the connection but does not prove the site is trustworthy.")

    if len(value) > 100:
        flag(10, "The URL is unusually long.")
    if "@" in parsed.netloc:
        flag(20, "The URL contains '@', which can disguise the actual destination.")
    if host.startswith("xn--") or ".xn--" in host:
        flag(15, "The domain contains punycode, which can be used in look-alike domains.")
    try:
        ipaddress.ip_address(host)
        flag(20, "The destination is an IP address rather than a normal domain name.")
    except ValueError:
        pass

    if host in SHORTENERS:
        flag(15, "The domain is a URL-shortening service, so the final destination is hidden.")
    labels = host.split(".")
    if len(labels) >= 5:
        flag(10, "The domain has many subdomains.")
    if host.count("-") >= 3:
        flag(10, "The domain contains several hyphens.")
    lowered = (host + " " + parsed.path + " " + parsed.query).lower()
    matched = sorted(word for word in SUSPICIOUS_WORDS if word in lowered)
    if matched:
        flag(min(20, len(matched) * 5), "Potentially deceptive keywords found: " + ", ".join(matched))

    dns_result = "Not checked"
    try:
        ip = socket.gethostbyname(host)
        dns_result = "DNS resolved to " + ip
    except Exception:
        flag(15, "The domain could not be resolved through DNS from this computer.")
        dns_result = "DNS lookup failed or is unavailable"

    cert_result = "Not checked"
    if parsed.scheme == "https":
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                    cert = secure_sock.getpeercert()
                    expiry = cert.get("notAfter", "Unknown")
                    cert_result = "TLS certificate presented; expiry: " + expiry
        except Exception:
            flag(10, "A valid TLS certificate could not be verified.")
            cert_result = "TLS certificate check failed or timed out"

    score = min(score, 100)
    if score < 20:
        level, label = "Low", "No obvious warning signs found"
    elif score < 45:
        level, label = "Medium", "Review this URL carefully"
    else:
        level, label = "High", "Several suspicious indicators found"

    return {
        "url": value, "host": host, "score": score, "level": level, "label": label,
        "findings": findings or ["No heuristic warning signs were detected."],
        "dns": dns_result, "tls": cert_result,
        "checked_at": datetime.datetime.now().strftime("%d %b %Y, %I:%M:%S %p")
    }

@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    entered = ""
    if request.method == "POST":
        entered = request.form.get("url", "")
        result = analyze_url(entered)
    return render_template("index.html", result=result, entered=entered)

if __name__ == "__main__":
    app.run(debug=True)
