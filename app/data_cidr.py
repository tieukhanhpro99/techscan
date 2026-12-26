from __future__ import annotations

import ipaddress

# Representative CIDR prefixes for major CDN, WAF, and Cloud providers.
# Used for lightweight offline ASN/Cloud attribution without external paid APIs.
_RAW_PROVIDER_CIDRS: list[tuple[str, str, list[str]]] = [
    ("Cloudflare", "CDN / WAF", [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    ]),
    ("Fastly", "CDN / WAF", [
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
        "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
        "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
        "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16", "2a04:4e40::/32", "2a04:4e42::/32",
    ]),
    ("Shopify", "E-commerce Platform", [
        "23.227.38.0/24", "23.227.39.0/24", "23.227.38.65/32",
    ]),
    ("Vercel", "Cloud / Edge", [
        "76.76.21.0/24", "76.223.126.0/24", "216.198.79.0/24",
    ]),
    ("Netlify", "Cloud / Edge", [
        "75.2.60.0/24", "99.83.190.0/24", "54.173.112.0/20",
    ]),
    ("Sucuri", "CDN / WAF", [
        "192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22",
    ]),
    ("Imperva / Incapsula", "CDN / WAF", [
        "199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22",
        "45.64.64.0/22", "185.11.124.0/22", "192.230.64.0/18", "107.154.0.0/16",
    ]),
    ("BunnyCDN", "CDN / WAF", [
        "84.17.32.0/19", "185.152.64.0/22", "169.150.192.0/18", "143.244.32.0/19",
    ]),
    ("Akamai", "CDN / WAF", [
        "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "23.192.0.0/11",
        "95.100.0.0/15", "96.6.0.0/15", "104.64.0.0/10", "184.24.0.0/13",
    ]),
    ("AWS CloudFront", "CDN / WAF", [
        "13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
        "18.64.0.0/14", "52.46.0.0/18", "52.84.0.0/15", "54.182.0.0/16",
        "54.192.0.0/16", "54.230.0.0/16", "64.252.64.0/18", "65.8.0.0/16",
        "99.84.0.0/16", "108.138.0.0/15", "143.204.0.0/16", "204.246.164.0/22",
    ]),
    ("AWS", "Cloud / Hosting", [
        "3.0.0.0/9", "3.128.0.0/9", "13.52.0.0/14", "13.112.0.0/14", "13.212.0.0/14",
        "15.164.0.0/15", "18.128.0.0/9", "34.192.0.0/10", "35.152.0.0/13",
        "52.0.0.0/11", "52.64.0.0/12", "54.64.0.0/11", "54.144.0.0/12",
    ]),
    ("Google Cloud", "Cloud / Hosting", [
        "34.64.0.0/10", "34.128.0.0/10", "35.184.0.0/13", "35.192.0.0/14",
        "35.196.0.0/15", "35.198.0.0/16", "35.200.0.0/13", "35.208.0.0/12",
        "35.224.0.0/12", "35.240.0.0/13", "130.211.0.0/16", "2600:1900::/28",
    ]),
    ("Microsoft Azure", "Cloud / Hosting", [
        "13.64.0.0/11", "13.96.0.0/13", "20.0.0.0/11", "20.32.0.0/11",
        "20.64.0.0/10", "20.128.0.0/10", "40.64.0.0/10", "51.104.0.0/15",
        "52.96.0.0/12", "52.160.0.0/11", "52.224.0.0/11", "104.40.0.0/13",
    ]),
    ("Oracle Cloud", "Cloud / Hosting", [
        "129.144.0.0/12", "130.61.0.0/16", "132.145.0.0/16", "138.1.0.0/16",
        "140.91.0.0/16", "140.238.0.0/16", "144.24.0.0/16", "150.136.0.0/16",
        "152.67.0.0/16", "152.70.0.0/16", "158.101.0.0/16", "168.138.0.0/16",
        "192.9.128.0/17", "193.122.0.0/15",
    ]),
    ("DigitalOcean", "Cloud / Hosting", [
        "64.225.0.0/16", "68.183.0.0/16", "104.131.0.0/16", "104.236.0.0/16",
        "128.199.0.0/16", "134.209.0.0/16", "138.68.0.0/16", "139.59.0.0/16",
        "142.93.0.0/16", "143.110.128.0/17", "143.198.0.0/16", "157.230.0.0/16",
        "159.65.0.0/16", "159.89.0.0/16", "161.35.0.0/16", "165.22.0.0/16",
        "167.71.0.0/16", "167.99.0.0/16", "174.138.0.0/17", "178.62.0.0/16",
        "188.166.0.0/16", "206.189.0.0/16",
    ]),
    ("Hetzner", "Cloud / Hosting", [
        "5.9.0.0/16", "49.12.0.0/15", "65.21.0.0/16", "65.108.0.0/15",
        "78.46.0.0/15", "88.198.0.0/16", "95.216.0.0/15", "116.202.0.0/15",
        "128.140.0.0/16", "135.181.0.0/16", "136.243.0.0/16", "138.201.0.0/16",
        "148.251.0.0/16", "157.90.0.0/16", "159.69.0.0/16", "162.55.0.0/16",
        "168.119.0.0/16", "195.201.0.0/16", "2a01:4f8::/32", "2a01:4f9::/32",
    ]),
]

_COMPILED_CIDRS: list[tuple[str, str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = [
    (provider, category, ipaddress.ip_network(cidr, strict=False))
    for provider, category, cidrs in _RAW_PROVIDER_CIDRS
    for cidr in cidrs
]


# Well-known ASN numbers for the providers in the table (AS13335 Cloudflare,
# AS15169 Google, AS16509 Amazon, AS8075 Microsoft, AS209242 Cloudflare WARP...).
_PROVIDER_ASN: dict[str, str] = {
    "Cloudflare": "AS13335", "Fastly": "AS54113", "Shopify": "AS13335 (via Cloudflare)",
    "Vercel": "AS13638", "Netlify": "AS54904", "Sucuri": "AS30148",
    "Imperva / Incapsula": "AS19551", "BunnyCDN": "AS54847", "Akamai": "AS20940",
    "AWS CloudFront": "AS16509", "AWS": "AS16509", "Google Cloud": "AS15169",
    "Microsoft Azure": "AS8075", "Oracle Cloud": "AS31898",
    "DigitalOcean": "AS14061", "Hetzner": "AS24940",
}


def lookup_ip_providers(ips: list[str]) -> list[dict[str, str]]:
    matches: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_ip in ips:
        try:
            addr = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        # Longest-prefix match wins so broad ranges (AWS 3.0.0.0/9) do not
        # shadow more specific CDN ranges.
        best: tuple[str, str, ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None
        for provider, category, net in _COMPILED_CIDRS:
            if addr.version == net.version and addr in net:
                if best is None or net.prefixlen > best[2].prefixlen:
                    best = (provider, category, net)
        if best is not None:
            provider, category, net = best
            key = (raw_ip, provider)
            if key not in seen:
                seen.add(key)
                matches.append(
                    {
                        "ip": raw_ip,
                        "provider": provider,
                        "cidr": str(net),
                        "category": category,
                        "asn": _PROVIDER_ASN.get(provider, ""),
                    }
                )
    return matches
