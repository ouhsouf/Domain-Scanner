# Domain Scanner

Analyse **passive** de la surface d'attaque externe d'un domaine : à partir d'une simple URL, l'outil détecte les défauts de configuration, les ports et CVE connus, les sous-domaines et les domaines liés, puis calcule un **score de sécurité global** (0–100, note A–F).

## Fonctionnalités

- **Failles de configuration** : SPF, DMARC, DNSSEC, CAA, certificat TLS, en-têtes de sécurité (HSTS, CSP, X-Frame-Options, cookies…), redirection HTTP → HTTPS, `security.txt`, CNAME orphelins (risque de subdomain takeover).
- **Ports et CVE connus** via [Shodan InternetDB](https://internetdb.shodan.io/) (données déjà indexées, aucun scan actif) ; signalement des services sensibles (RDP, SMB, bases de données, protocoles ICS…).
- **Sous-domaines** via Certificate Transparency (crt.sh), AlienVault OTX et HackerTarget, avec résolution DNS (actif / inactif).
- **Domaines liés** via certificats partagés, MX, NS, SPF, SAN TLS et CNAME.
- **Score global** et sous-scores par catégorie (Messagerie, Web, TLS, DNS, Exposition, Surface).
- Interface web en français, thème clair/sombre.

## Installation

```bash
git clone https://github.com/ouhsouf/domain-scanner.git
cd domain-scanner
pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Ouvrir ensuite http://127.0.0.1:8000.

## Sécurité de l'outil

- Analyse strictement passive : aucune exploitation, aucun scan de ports actif.
- Écoute en local par défaut (`127.0.0.1`) ; ne pas l'exposer sur Internet sans authentification.
- Protection anti-SSRF : adresses IP et noms internes refusés, redirections revalidées.
- Limitation à 6 analyses par minute et par IP.

## Limites

- Les CVE d'InternetDB sont déduites des versions détectées : elles sont indicatives et à confirmer.
- Les sources externes (crt.sh, HackerTarget…) peuvent être lentes, limitées en débit ou indisponibles.
- Un lien technique entre deux domaines (hébergeur, CDN, messagerie) n'implique pas forcément la même organisation.

## Usage responsable

N'analysez que des domaines dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation. L'auteur décline toute responsabilité en cas d'usage abusif.
