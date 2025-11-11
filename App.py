"""
TP: Analyse avancée d'une URL — Version finale avec rapport PDF formaté
"""

import re
import ssl
import socket
import requests
import whois
from base64 import urlsafe_b64encode
from urllib.parse import urlparse
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm

# ==== CONFIG ====
api_key = "d91c3cd9cf79547ed22bc21feb996d2c74c453838fbcda663d11e3da6285972d"  # votre clé VirusTotal
api_url = "https://www.virustotal.com/api/v3/urls"
rapport_pdf = "rapport.pdf"

# ==== INPUT ====
url = input("👉 Entrez l'URL à analyser : ").strip()
if not url:
    print("❌ Aucune URL saisie.")
    raise SystemExit(1)

print("\n=== Analyse avancée d'une URL ===\n")
report_lines = []  # Contenu du rapport PDF

def add(line=""):
    """Ajoute une ligne au rapport et à l'affichage console."""
    print(line)
    report_lines.append(line)

# -------------------------------------------------
# 1) URL parts
# -------------------------------------------------
parsed = urlparse(url)
add("== Détails de l'URL ==")
add(f"Schéma      : {parsed.scheme}")
add(f"Hôte        : {parsed.netloc}")
add(f"Chemin      : {parsed.path}")
add(f"Paramètres  : {parsed.query}")
add("")

# -------------------------------------------------
# 2) Redirections
# -------------------------------------------------
add("== Détection de redirections ==")
try:
    r = requests.get(url, allow_redirects=True, timeout=10)
    if r.history:
        for i, step in enumerate(r.history, 1):
            add(f"{i}. {step.url} → {step.status_code}")
        add(f"URL finale : {r.url}")
    else:
        add("Aucune redirection détectée.")
except Exception as e:
    add(f"Erreur lors de la vérification : {e}")
add("")

# -------------------------------------------------
# 3) Certificat SSL
# -------------------------------------------------
add("== Validité du certificat SSL ==")
if parsed.scheme == "https":
    try:
        hostname = parsed.hostname
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        add(f"Sujet     : {dict(x[0] for x in cert['subject'])}")
        add(f"Émetteur  : {dict(x[0] for x in cert['issuer'])}")
        add(f"Valide du : {cert['notBefore']}")
        add(f"Jusqu'à   : {cert['notAfter']}")
    except Exception as e:
        add(f"Erreur SSL : {e}")
else:
    add("URL non HTTPS — pas de certificat SSL.")
add("")

# -------------------------------------------------
# 4) Ancienneté du domaine (WHOIS)
# -------------------------------------------------
add("== Ancienneté du domaine ==")
try:
    w = whois.whois(parsed.hostname)
    add(f"Nom de domaine : {parsed.hostname}")
    add(f"Date de création : {w.creation_date}")
    add(f"Date d’expiration : {w.expiration_date}")
except Exception as e:
    add(f"Erreur WHOIS : {e}")
add("")

# -------------------------------------------------
# 5) Éléments suspects (regex)
# -------------------------------------------------
add("== Résumé des éléments suspects ==")
pattern = re.compile(r'\b(login|signin|verify|update|password|secure|free|bonus|gift|prize|'
                     r'bitcoin|wallet|bank|support|account|confirm|urgent)\b', re.I)

found = sorted(set(m.group(0).lower() for m in pattern.finditer(url)))
try:
    resp = requests.get(url, timeout=10)
    found += [m.group(0).lower() for m in pattern.finditer(resp.text[:5000])]
except Exception:
    pass

found = sorted(set(found))
add("Mots-clés détectés : " + (", ".join(found) if found else "Aucun mot suspect détecté."))
add("")

# -------------------------------------------------
# 6) VirusTotal (snippet exact du TP)
# -------------------------------------------------
add("== Vérification VirusTotal ==")
try:
    url_id = urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": api_key}

    response = requests.get(f"{api_url}/{url_id}", headers=headers, timeout=20)
    if response.status_code == 200:
        data = response.json()
        add("Analyse trouvée sur VirusTotal ✅")
        stats = data["data"]["attributes"]["last_analysis_stats"]
        add(f"Résultats des moteurs : {stats}")
    elif response.status_code == 404:
        add("URL non trouvée sur VirusTotal — soumission...")
        submit = requests.post(api_url, data={"url": url}, headers=headers, timeout=20)
        if submit.status_code in (200, 201, 202):
            add("Soumise avec succès, réessayez dans quelques secondes.")
        else:
            add(f"Erreur lors de la soumission : {submit.status_code}")
    else:
        add(f"Erreur lors de la requête : {response.status_code}")
except Exception as e:
    add(f"Erreur VirusTotal : {e}")
add("")
add("=== Fin de l'analyse ===")

# -------------------------------------------------
# 7) Rapport PDF formaté
# -------------------------------------------------
def save_formatted_pdf(path: str, lines):
    """Crée un rapport PDF avec une mise en page propre et claire."""
    c = canvas.Canvas(path, pagesize=A4)
    width, height = A4
    x, y = 2 * cm, height - 2.5 * cm

    # --- En-tête ---
    c.setFont("Helvetica-Bold", 16)
    c.drawString(x, y, "Rapport d'Analyse Avancée d'URL")
    y -= 1 * cm
    c.setFont("Helvetica", 11)

    # --- Contenu ---
    for line in lines:
        if not line.strip():
            y -= 6  # saut de ligne
            continue
        wrapped = []
        while len(line) > 100:
            cut = line.rfind(" ", 0, 100)
            if cut == -1: cut = 100
            wrapped.append(line[:cut])
            line = line[cut:].lstrip()
        wrapped.append(line)
        for l in wrapped:
            c.drawString(x, y, l)
            y -= 12
            if y < 2 * cm:  # nouvelle page si espace insuffisant
                c.showPage()
                y = height - 2 * cm
                c.setFont("Helvetica", 11)
    # --- Pied de page ---
    c.setFont("Helvetica-Oblique", 9)
    c.drawString(2 * cm, 1.5 * cm, "Analyse réalisée automatiquement via script Python (TP API VirusTotal)")
    c.save()

try:
    save_formatted_pdf(rapport_pdf, report_lines)
    print(f"\n📝 Rapport PDF généré avec succès : {rapport_pdf}")
except Exception as e:
    print(f"\n⚠️ Erreur lors de la génération du PDF : {e}")
