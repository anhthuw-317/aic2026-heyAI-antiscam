
from urllib.parse import urlparse
import ipaddress
import pandas as pd


def extract_url_features(url, suspicious_tlds=None):
    raw_url = str(url).strip()

    if not raw_url.startswith(("http://", "https://")):
        raw_url = "http://" + raw_url

    parsed = urlparse(raw_url)

    hostname = (parsed.hostname or "").lower()

    # Giu nguyen www, khong loai bo subdomain
    tld_parts = hostname.split(".") if hostname else []
    tld = tld_parts[-1] if len(tld_parts) > 1 else "unknown"

    # Chuan hoa URL nhung giu scheme va www
    normalized_url = parsed.scheme.lower() + "://" + hostname

    if parsed.port:
        normalized_url += ":" + str(parsed.port)

    normalized_url += parsed.path

    if parsed.query:
        normalized_url += "?" + parsed.query

    if parsed.fragment:
        normalized_url += "#" + parsed.fragment

    # Tinh cac dac trung theo hostname
    try:
        ipaddress.ip_address(hostname)
        ip_present = True
    except ValueError:
        ip_present = False

    suspicious_tlds = suspicious_tlds or set()

    return {
        "url_norm": normalized_url,
        "url_len": len(hostname),
        "num_dots": hostname.count("."),
        "num_subdomains": max(len(tld_parts) - 2, 0),
        "has_ip": float(ip_present),
        "has_at": float("@" in raw_url),
        "suspicious_tld": float(tld in suspicious_tlds),
        "tld": tld
    }


def build_url_features(url_series, suspicious_tlds=None):
    rows = [
        extract_url_features(url, suspicious_tlds)
        for url in url_series
    ]

    return pd.DataFrame(rows, index=url_series.index)
