"""
Domain Scanner — analyse PASSIVE de la surface d'attaque externe d'un domaine.

Sources : DNS public, Certificate Transparency (crt.sh), AlienVault OTX,
HackerTarget, Shodan InternetDB (données déjà indexées, aucun scan actif),
une requête HTTPS GET sur la page d'accueil et une connexion TLS standard.

Lancer :  uvicorn app:app --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import dns.asyncresolver
import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE = Path(__file__).parent
app = FastAPI(title="Domain Scanner", docs_url=None, redoc_url=None)

UA = "DomainScanner/1.0 (evaluation passive de securite)"
SEV_ORDER = ["info", "low", "medium", "high", "critical"]
WEIGHT = {"critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0}
MAX_RESOLVE = 300
MAX_IPS = 40

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
SECOND_LEVEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "com.br", "co.nz", "com.tr", "co.za", "com.cn", "com.mx", "co.in",
}
RISKY_PORTS = {
    21: ("FTP", "medium"), 23: ("Telnet", "high"), 445: ("SMB", "high"),
    1433: ("MSSQL", "high"), 3306: ("MySQL", "high"), 3389: ("RDP", "high"),
    5432: ("PostgreSQL", "high"), 5900: ("VNC", "high"), 5984: ("CouchDB", "high"),
    6379: ("Redis", "high"), 9200: ("Elasticsearch", "high"),
    11211: ("Memcached", "high"), 27017: ("MongoDB", "high"),
    2375: ("API Docker non chiffrée", "critical"),
    502: ("Modbus (ICS)", "high"), 102: ("S7comm (ICS)", "high"),
    44818: ("EtherNet/IP (ICS)", "high"), 47808: ("BACnet (ICS)", "high"),
}
TAKEOVER_PROVIDERS = (
    "github.io", "herokuapp.com", "herokudns.com", "azurewebsites.net",
    "cloudapp.net", "trafficmanager.net", "s3.amazonaws.com", "s3-website",
    "elasticbeanstalk.com", "wordpress.com", "zendesk.com", "statuspage.io",
    "ghost.io", "pantheonsite.io", "readme.io", "surge.sh", "netlify.app",
    "bitbucket.io", "unbouncepages.com", "helpscoutdocs.com",
)

# --------------------------------------------------------------------------- #
# Utilitaires
# --------------------------------------------------------------------------- #

_hits: dict[str, list[float]] = defaultdict(list)


def rate_limited(key: str, limit: int = 6, window: int = 60) -> bool:
    now = time.time()
    _hits[key] = [t for t in _hits[key] if now - t < window]
    if len(_hits[key]) >= limit:
        return True
    _hits[key].append(now)
    return False


def normalize(raw: str) -> str:
    raw = (raw or "").strip().lower()
    if "://" not in raw:
        raw = "//" + raw
    host = (urlparse(raw).hostname or "").rstrip(".")
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        raise ValueError("Domaine invalide")
    if not DOMAIN_RE.match(host):
        raise ValueError("Domaine invalide (les adresses IP et noms internes sont refusés)")
    return host


def registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def F(cat, sev, title, detail="", reco="", target=""):
    return {"category": cat, "severity": sev, "title": title,
            "detail": detail, "recommendation": reco, "target": target}


def sev_max(a: str, b: str) -> str:
    return a if SEV_ORDER.index(a) >= SEV_ORDER.index(b) else b


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #

RES = dns.asyncresolver.Resolver(configure=False)
RES.nameservers = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
RES.lifetime = 5
RES.timeout = 2.5


async def dns_q(name: str, rtype: str) -> list[str]:
    try:
        ans = await RES.resolve(name, rtype)
        return [r.to_text() for r in ans]
    except Exception:
        return []


def txt_join(t: str) -> str:
    return "".join(re.findall(r'"([^"]*)"', t)) or t


async def collect_dns(domain: str) -> dict:
    types = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA", "DNSKEY"]
    res = await asyncio.gather(*[dns_q(domain, t) for t in types],
                               dns_q(f"_dmarc.{domain}", "TXT"))
    d = dict(zip(types, res[:-1]))
    d["TXT"] = [txt_join(t) for t in d["TXT"]]
    d["DMARC"] = [txt_join(t) for t in res[-1]]
    d["MX_HOSTS"] = sorted({m.split()[-1].rstrip(".").lower() for m in d["MX"]})
    d["NS"] = sorted({n.rstrip(".").lower() for n in d["NS"]})
    return d


# --------------------------------------------------------------------------- #
# Requêtes HTTP sécurisées (anti-SSRF)
# --------------------------------------------------------------------------- #

async def host_is_public(host: str) -> bool:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None)
    except OSError:
        return False
    return bool(infos) and all(is_public_ip(i[4][0]) for i in infos)


async def safe_get(client: httpx.AsyncClient, url: str, follow: bool = True,
                   max_hops: int = 5) -> httpx.Response:
    r = None
    for _ in range(max_hops + 1):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError("URL refusée")
        if not await host_is_public(p.hostname):
            raise ValueError("Cible non publique refusée")
        r = await client.get(url, follow_redirects=False)
        if follow and r.is_redirect and r.headers.get("location"):
            url = urljoin(str(r.url), r.headers["location"])
            continue
        return r
    return r


# --------------------------------------------------------------------------- #
# Énumération de sous-domaines et domaines liés (sources passives)
# --------------------------------------------------------------------------- #

async def src_crtsh(client, domain):
    err = "erreur"
    for _ in range(2):
        try:
            r = await client.get("https://crt.sh/", timeout=35,
                                 params={"q": f"%.{domain}", "output": "json"})
            r.raise_for_status()
            names = [n for row in r.json() for n in row.get("name_value", "").split("\n")]
            return names, "ok"
        except Exception as e:  # noqa: BLE001
            err = f"erreur ({type(e).__name__})"
            await asyncio.sleep(1.5)
    return [], err


async def src_otx(client, domain):
    try:
        r = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=20)
        r.raise_for_status()
        return [p.get("hostname", "") for p in r.json().get("passive_dns", [])], "ok"
    except Exception as e:  # noqa: BLE001
        return [], f"erreur ({type(e).__name__})"


async def src_hackertarget(client, domain):
    try:
        r = await client.get("https://api.hackertarget.com/hostsearch/",
                             params={"q": domain}, timeout=20)
        txt = r.text.strip()
        if r.status_code != 200 or txt.lower().startswith(("error", "api count")):
            return [], "limite atteinte ou indisponible"
        return [l.split(",")[0] for l in txt.splitlines() if "," in l], "ok"
    except Exception as e:  # noqa: BLE001
        return [], f"erreur ({type(e).__name__})"


def classify(names, domain):
    subs: set[str] = set()
    other: dict[str, set[str]] = defaultdict(set)
    for n in names:
        n = n.strip().lower().lstrip("*.").rstrip(".")
        if not n or " " in n or "@" in n:
            continue
        if n == domain or n.endswith("." + domain):
            subs.add(n)
        elif DOMAIN_RE.match(n):
            other[n].add("certificat")
    subs.discard(domain)
    return subs, other


async def resolve_hosts(hosts: list[str]) -> list[dict]:
    sem = asyncio.Semaphore(30)

    async def one(h):
        async with sem:
            a, aaaa, c = await asyncio.gather(
                dns_q(h, "A"), dns_q(h, "AAAA"), dns_q(h, "CNAME"))
        return {"host": h, "ips": a, "ipv6": aaaa,
                "cname": c[0].rstrip(".").lower() if c else None}

    return list(await asyncio.gather(*[one(h) for h in hosts]))


# --------------------------------------------------------------------------- #
# Web / TLS
# --------------------------------------------------------------------------- #

async def analyze_web(domain: str, client: httpx.AsyncClient) -> dict:
    out: dict = {"reachable": False}
    for host in (domain, f"www.{domain}"):
        try:
            r = await safe_get(client, f"https://{host}/")
            h = {k.lower(): v for k, v in r.headers.items()}
            out.update({
                "reachable": True, "https": True, "url": str(r.url), "status": r.status_code,
                "headers": h, "cookies": r.headers.get_list("set-cookie"),
            })
            break
        except Exception as e:  # noqa: BLE001
            out["error"] = str(e)[:140] or type(e).__name__
    if not out["reachable"]:
        try:
            r = await safe_get(client, f"http://{domain}/")
            out.update({"reachable": True, "https": False, "url": str(r.url),
                        "status": r.status_code,
                        "headers": {k.lower(): v for k, v in r.headers.items()},
                        "cookies": r.headers.get_list("set-cookie")})
        except Exception:  # noqa: BLE001
            pass
    try:
        r = await safe_get(client, f"http://{domain}/", follow=False)
        loc = r.headers.get("location", "")
        out["http_redirects_to_https"] = r.is_redirect and loc.lower().startswith("https://")
    except Exception:  # noqa: BLE001
        out["http_redirects_to_https"] = None
    try:
        r = await safe_get(client, f"https://{domain}/.well-known/security.txt")
        out["security_txt"] = r.status_code == 200 and "contact" in r.text.lower()
    except Exception:  # noqa: BLE001
        out["security_txt"] = None
    return out


def tls_info_sync(host: str) -> dict:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        if not infos or not all(is_public_ip(i[4][0]) for i in infos):
            return {"error": "cible non publique"}
    except OSError:
        return {"error": "résolution impossible"}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=6) as s, \
                ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert()
            exp = ssl.cert_time_to_seconds(cert["notAfter"])
            return {
                "valid": True, "version": ss.version(), "cipher": ss.cipher()[0],
                "issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName"),
                "not_after": datetime.fromtimestamp(exp, timezone.utc).isoformat(),
                "days_left": int((exp - time.time()) // 86400),
                "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"],
            }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": e.verify_message}
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}


# --------------------------------------------------------------------------- #
# Shodan InternetDB (passif)
# --------------------------------------------------------------------------- #

async def internetdb(client: httpx.AsyncClient, ips: list[str]) -> dict:
    sem = asyncio.Semaphore(8)

    async def one(ip):
        async with sem:
            try:
                r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=12)
                if r.status_code == 200:
                    return ip, r.json()
            except Exception:  # noqa: BLE001
                pass
        return ip, None

    res = await asyncio.gather(*[one(ip) for ip in ips])
    return {ip: d for ip, d in res if d}


# --------------------------------------------------------------------------- #
# Génération des constats
# --------------------------------------------------------------------------- #

def email_findings(d: dict) -> list[dict]:
    out = []
    has_mx = bool(d["MX_HOSTS"])
    spf = [t for t in d["TXT"] if t.lower().startswith("v=spf1")]
    if not spf:
        out.append(F("Messagerie", "high" if has_mx else "low", "SPF absent",
                     "Aucun enregistrement SPF : n'importe quel serveur peut usurper l'expéditeur.",
                     "Publier un enregistrement TXT « v=spf1 … -all »."))
    elif len(spf) > 1:
        out.append(F("Messagerie", "medium", "Plusieurs enregistrements SPF",
                     "Plusieurs SPF invalident la politique (PermError).",
                     "Fusionner en un seul enregistrement."))
    else:
        s = spf[0].lower()
        if re.search(r"(^|\s)\+all\b", s) or s.endswith(" ?all"):
            out.append(F("Messagerie", "high", "SPF permissif (+all / ?all)", spf[0],
                         "Terminer par « -all » (ou « ~all » en transition)."))
        elif "~all" in s:
            out.append(F("Messagerie", "low", "SPF en softfail (~all)", spf[0],
                         "Passer à « -all » une fois les expéditeurs légitimes validés."))
        elif "-all" not in s and "redirect=" not in s:
            out.append(F("Messagerie", "medium", "SPF sans mécanisme « all » final", spf[0],
                         "Ajouter « -all » en fin d'enregistrement."))
        lookups = len(re.findall(r"\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)", s))
        if lookups > 10:
            out.append(F("Messagerie", "medium", "SPF : plus de 10 requêtes DNS",
                         f"≈{lookups} mécanismes déclenchant une requête DNS (limite RFC : 10).",
                         "Aplatir ou réduire les « include »."))
    dmarc = [t for t in d["DMARC"] if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append(F("Messagerie", "high" if has_mx else "low", "DMARC absent",
                     "Aucune politique DMARC sur _dmarc." ,
                     "Publier « v=DMARC1; p=quarantine; rua=mailto:… » puis passer à p=reject."))
    else:
        dm = dmarc[0].lower()
        m = re.search(r"\bp=(\w+)", dm)
        pol = m.group(1) if m else "none"
        if pol == "none":
            out.append(F("Messagerie", "medium", "DMARC en mode surveillance (p=none)", dmarc[0],
                         "Passer à p=quarantine puis p=reject."))
        if "rua=" not in dm:
            out.append(F("Messagerie", "low", "DMARC sans rapports agrégés (rua)", dmarc[0],
                         "Ajouter une adresse rua pour superviser les usurpations."))
    return out


def dns_findings(d: dict) -> list[dict]:
    out = []
    if not d["CAA"]:
        out.append(F("DNS", "low", "Pas d'enregistrement CAA",
                     "Toute autorité de certification peut émettre un certificat.",
                     "Restreindre via CAA aux AC utilisées."))
    if not d["DNSKEY"]:
        out.append(F("DNS", "low", "DNSSEC non activé",
                     "Les réponses DNS de la zone ne sont pas signées.",
                     "Activer DNSSEC chez le registrar / hébergeur DNS."))
    if 0 < len(d["NS"]) < 2:
        out.append(F("DNS", "medium", "Un seul serveur de noms",
                     f"NS : {', '.join(d['NS'])}", "Déclarer au moins 2 NS indépendants."))
    return out


def tls_findings(t: dict, domain: str) -> list[dict]:
    out = []
    if t.get("valid") is False:
        out.append(F("TLS", "high", "Certificat TLS invalide", t.get("error", ""),
                     "Installer un certificat valide couvrant le nom.", domain))
    elif t.get("valid"):
        dl = t["days_left"]
        if dl < 0:
            out.append(F("TLS", "critical", "Certificat expiré", f"Expiré depuis {-dl} jours.",
                         "Renouveler immédiatement.", domain))
        elif dl <= 14:
            out.append(F("TLS", "high", "Certificat expire sous 14 jours", f"{dl} jours restants.",
                         "Renouveler / automatiser (ACME).", domain))
        elif dl <= 30:
            out.append(F("TLS", "medium", "Certificat expire sous 30 jours", f"{dl} jours restants.",
                         "Planifier le renouvellement.", domain))
    return out


def web_findings(w: dict, domain: str) -> list[dict]:
    out = []
    if not w.get("reachable"):
        return out
    h = w.get("headers", {})
    if not w.get("https"):
        out.append(F("Web", "high", "Site non disponible en HTTPS",
                     "Le service ne répond qu'en HTTP clair.", "Déployer HTTPS partout.", domain))
    elif w.get("http_redirects_to_https") is False:
        out.append(F("Web", "medium", "Pas de redirection HTTP → HTTPS",
                     "Le port 80 ne redirige pas vers HTTPS.", "Forcer la redirection 301.", domain))
    hsts = h.get("strict-transport-security")
    if w.get("https"):
        if not hsts:
            out.append(F("Web", "medium", "En-tête HSTS absent",
                         "Le navigateur n'est pas forcé d'utiliser HTTPS.",
                         "Strict-Transport-Security: max-age=31536000; includeSubDomains", domain))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if m and int(m.group(1)) < 15552000:
                out.append(F("Web", "low", "HSTS : durée trop courte", hsts,
                             "max-age ≥ 15552000 (6 mois).", domain))
    csp = h.get("content-security-policy")
    if not csp:
        out.append(F("Web", "medium", "Content-Security-Policy absente",
                     "Aucune défense en profondeur contre XSS / injection de contenu.",
                     "Définir une CSP restrictive.", domain))
    elif re.search(r"script-src[^;]*'unsafe-(inline|eval)'", csp):
        out.append(F("Web", "low", "CSP affaiblie (unsafe-inline/eval)", csp[:200],
                     "Utiliser des nonces ou des hashes.", domain))
    if "x-frame-options" not in h and "frame-ancestors" not in (csp or ""):
        out.append(F("Web", "low", "Protection clickjacking absente",
                     "Ni X-Frame-Options ni frame-ancestors.",
                     "X-Frame-Options: DENY ou CSP frame-ancestors 'self'.", domain))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(F("Web", "low", "X-Content-Type-Options absent",
                     "", "X-Content-Type-Options: nosniff", domain))
    if "referrer-policy" not in h:
        out.append(F("Web", "low", "Referrer-Policy absente", "",
                     "Referrer-Policy: strict-origin-when-cross-origin", domain))
    if "permissions-policy" not in h:
        out.append(F("Web", "info", "Permissions-Policy absente", "",
                     "Restreindre caméra, micro, géolocalisation…", domain))
    srv, xpb = h.get("server", ""), h.get("x-powered-by", "")
    if re.search(r"\d+\.\d+", srv):
        out.append(F("Web", "low", "Version du serveur divulguée", f"Server: {srv}",
                     "Masquer la version (ServerTokens Prod, server_tokens off).", domain))
    if xpb:
        out.append(F("Web", "low", "Technologie divulguée (X-Powered-By)", xpb,
                     "Supprimer l'en-tête.", domain))
    no_sec = [c.split("=")[0] for c in w.get("cookies", []) if "secure" not in c.lower()]
    no_http = [c.split("=")[0] for c in w.get("cookies", []) if "httponly" not in c.lower()]
    if no_sec and w.get("https"):
        out.append(F("Web", "medium", "Cookies sans attribut Secure", ", ".join(no_sec[:8]),
                     "Ajouter Secure.", domain))
    if no_http:
        out.append(F("Web", "low", "Cookies sans HttpOnly", ", ".join(no_http[:8]),
                     "Ajouter HttpOnly (hors cookies lus par JS).", domain))
    if w.get("security_txt") is False:
        out.append(F("Web", "info", "security.txt absent",
                     "Pas de point de contact pour la divulgation de vulnérabilités.",
                     "Publier /.well-known/security.txt (RFC 9116).", domain))
    return out


def takeover_findings(resolved: list[dict]) -> list[dict]:
    out = []
    for r in resolved:
        if r["cname"] and not r["ips"] and not r["ipv6"]:
            prov = next((p for p in TAKEOVER_PROVIDERS if p in r["cname"]), None)
            out.append(F("Surface", "high" if prov else "low",
                         "CNAME orphelin" + (" — risque de subdomain takeover" if prov else ""),
                         f"{r['host']} → {r['cname']} ne résout vers aucune IP.",
                         "Supprimer l'enregistrement ou récupérer la ressource cible.", r["host"]))
    return out


def exposure_findings(db: dict, ip_hosts: dict) -> list[dict]:
    out = []
    for ip, d in db.items():
        names = ", ".join(sorted(ip_hosts.get(ip, []))[:3]) or ip
        risky = [(p, *RISKY_PORTS[p]) for p in d.get("ports", []) if p in RISKY_PORTS]
        if risky:
            sev = "info"
            for _, _, s in risky:
                sev = sev_max(sev, s)
            out.append(F("Exposition", sev, f"Services sensibles exposés sur {ip}",
                         "Ports : " + ", ".join(f"{p} ({n})" for p, n, _ in risky),
                         "Fermer l'accès Internet, filtrer par IP ou passer par VPN.", names))
        v = d.get("vulns", [])
        if v:
            out.append(F("Exposition", "high" if len(v) >= 3 else "medium",
                         f"{len(v)} CVE associée(s) à {ip}",
                         ", ".join(sorted(v)[:12]) + (" …" if len(v) > 12 else "") +
                         " — déduites des versions détectées, à confirmer.",
                         "Vérifier les versions réelles et appliquer les correctifs.", names))
        tags = set(d.get("tags", []))
        if tags & {"compromised", "malware"}:
            out.append(F("Exposition", "critical", f"IP signalée comme compromise ({ip})",
                         f"Tags : {', '.join(sorted(tags))}", "Investigation immédiate.", names))
        if tags & {"eol-os", "eol-product"}:
            out.append(F("Exposition", "medium", f"Logiciel en fin de vie sur {ip}",
                         f"Tags : {', '.join(sorted(tags))}", "Migrer vers une version supportée.", names))
        if "self-signed" in tags:
            out.append(F("Exposition", "low", f"Certificat auto-signé sur {ip}", "",
                         "Utiliser un certificat d'une AC reconnue.", names))
        if len(d.get("ports", [])) > 10:
            out.append(F("Exposition", "low", f"Surface de ports large sur {ip}",
                         f"{len(d['ports'])} ports ouverts.", "Réduire les ports exposés.", names))
    return out


def score(findings: list[dict]) -> tuple[int, str, dict, dict]:
    counts = {s: 0 for s in reversed(SEV_ORDER)}
    cats: dict[str, int] = defaultdict(int)
    cat_n: dict[str, int] = defaultdict(int)
    for f in findings:
        counts[f["severity"]] += 1
        cats[f["category"]] += WEIGHT[f["severity"]]
        cat_n[f["category"]] += 1
    total = max(0, 100 - sum(WEIGHT[f["severity"]] for f in findings))
    grade = "A" if total >= 90 else "B" if total >= 80 else "C" if total >= 65 \
        else "D" if total >= 50 else "E" if total >= 35 else "F"
    categories = {c: {"score": max(0, 100 - cats.get(c, 0)), "count": cat_n.get(c, 0)}
                  for c in ["Messagerie", "Web", "TLS", "DNS", "Exposition", "Surface"]}
    return total, grade, counts, categories


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #

class ScanRequest(BaseModel):
    target: str


@app.post("/api/scan")
async def scan(req: ScanRequest, request: Request):
    ip = request.client.host if request.client else "?"
    if rate_limited(ip):
        raise HTTPException(429, "Trop de requêtes, réessayez dans une minute.")
    try:
        domain = normalize(req.target)
    except ValueError as e:
        raise HTTPException(400, str(e))

    t0 = time.time()
    api = httpx.AsyncClient(headers={"User-Agent": UA}, timeout=20)
    web_client = httpx.AsyncClient(headers={"User-Agent": UA}, timeout=8, verify=False)
    try:
        # Phase 1 : collecte en parallèle
        dns_d, (crt, otx, ht), web, tls = await asyncio.gather(
            collect_dns(domain),
            asyncio.gather(src_crtsh(api, domain), src_otx(api, domain),
                           src_hackertarget(api, domain)),
            analyze_web(domain, web_client),
            asyncio.to_thread(tls_info_sync, domain),
        )
        sources = {"crt.sh": crt[1], "AlienVault OTX": otx[1], "HackerTarget": ht[1]}
        subs, other = classify(crt[0] + otx[0] + ht[0], domain)

        # Domaines liés : certificats, MX, NS, SPF, SAN TLS
        related: dict[str, dict] = {}

        def add_rel(host: str, relation: str):
            host = host.strip().lower().rstrip(".")
            if not host or not DOMAIN_RE.match(host):
                return
            reg = registrable(host)
            if reg == registrable(domain):
                return
            e = related.setdefault(reg, {"relations": set(), "hosts": set()})
            e["relations"].add(relation)
            e["hosts"].add(host)

        for n in other:
            add_rel(n, "certificat partagé")
        for h in dns_d["MX_HOSTS"]:
            add_rel(h, "MX")
        for h in dns_d["NS"]:
            add_rel(h, "NS")
        for t in dns_d["TXT"]:
            if t.lower().startswith("v=spf1"):
                for m in re.findall(r"(?:include:|redirect=|a:|mx:)([A-Za-z0-9._-]+)", t):
                    add_rel(m, "SPF")
        for s in tls.get("san", []):
            s = s.lstrip("*.").lower()
            if not (s == domain or s.endswith("." + domain)):
                add_rel(s, "certificat TLS")
            else:
                subs.add(s)
        subs.discard(domain)

        # Phase 2 : résolution des sous-domaines puis InternetDB
        ordered = sorted(subs)
        resolved = await resolve_hosts(ordered[:MAX_RESOLVE])
        for h in ordered[MAX_RESOLVE:]:
            resolved.append({"host": h, "ips": [], "ipv6": [], "cname": None, "unresolved": True})
        for r in resolved:
            if r["cname"]:
                add_rel(r["cname"], "CNAME")

        ip_hosts: dict[str, set[str]] = defaultdict(set)
        for a in dns_d["A"]:
            ip_hosts[a].add(domain)
        for r in resolved:
            for a in r["ips"]:
                ip_hosts[a].add(r["host"])
        ips = [i for i in ip_hosts if is_public_ip(i)][:MAX_IPS]
        db = await internetdb(api, ips)

        findings = (
            email_findings(dns_d) + dns_findings(dns_d) + tls_findings(tls, domain)
            + web_findings(web, domain) + takeover_findings(resolved)
            + exposure_findings(db, ip_hosts)
        )
        findings.sort(key=lambda f: -SEV_ORDER.index(f["severity"]))
        total, grade, counts, categories = score(findings)

        web_out = {k: v for k, v in web.items() if k not in ("cookies",)}
        resolved.sort(key=lambda r: (not r["ips"], r["host"]))
        return {
            "target": domain,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "duration_s": round(time.time() - t0, 1),
            "score": total, "grade": grade, "counts": counts, "categories": categories,
            "findings": findings,
            "subdomains": resolved,
            "related_domains": sorted(
                [{"domain": d, "relations": sorted(v["relations"]),
                  "hosts": sorted(v["hosts"])[:6]} for d, v in related.items()],
                key=lambda x: (-len(x["relations"]), x["domain"]))[:300],
            "exposure": {ip: {**d, "hosts": sorted(ip_hosts.get(ip, []))[:6]} for ip, d in db.items()},
            "ips_checked": len(ips),
            "dns": dns_d, "web": web_out, "tls": tls, "sources": sources,
        }
    finally:
        await api.aclose()
        await web_client.aclose()


@app.get("/")
async def index():
    for p in (BASE / "static" / "index.html", BASE / "index.html"):
        if p.exists():
            return FileResponse(p)
    raise HTTPException(404, "index.html introuvable (placez-le dans static/ ou à côté de app.py)")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
