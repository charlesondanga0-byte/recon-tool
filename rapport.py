from jinja2 import Template
from datetime import datetime

TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Rapport de Reconnaissance — {{ cible }}</title>
<style>
  body { font-family: Arial, sans-serif; background: #0d1117; color: #c9d1d9; margin: 40px; }
  h1 { color: #58a6ff; border-bottom: 2px solid #58a6ff; padding-bottom: 10px; }
  h2 { color: #79c0ff; margin-top: 30px; }
  .info { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 15px; margin: 10px 0; }
  .port { display: inline-block; background: #1f6feb; color: white; padding: 3px 10px; border-radius: 4px; margin: 3px; }
  .cve { background: #161b22; border-left: 4px solid #f85149; padding: 10px; margin: 8px 0; border-radius: 4px; }
  .cve.haute { border-color: #f85149; }
  .cve.moyenne { border-color: #e3b341; }
  .score { font-weight: bold; color: #f85149; }
  .score.moyenne { color: #e3b341; }
  .banniere { font-family: monospace; color: #8b949e; font-size: 12px; }
  .tag { background: #21262d; padding: 2px 8px; border-radius: 4px; font-size: 12px; margin: 2px; display: inline-block; }
  footer { margin-top: 50px; color: #8b949e; font-size: 12px; border-top: 1px solid #30363d; padding-top: 10px; }
</style>
</head>
<body>
<h1>🔍 Rapport de Reconnaissance</h1>
<div class="info">
  <strong>Cible :</strong> {{ cible }}<br>
  <strong>IP :</strong> {{ ip }}<br>
  <strong>Date :</strong> {{ date }}<br>
  <strong>Outil :</strong> ReconTool v1.0 — Charles Ondoua
</div>

<h2>🔌 Ports ouverts</h2>
{% for port in ports %}
<div class="info">
  <span class="port">{{ port.port }}/tcp</span>
  <strong>{{ port.service }}</strong><br>
  <span class="banniere">{{ port.banniere }}</span>
</div>
{% endfor %}

<h2>🌐 Informations DNS</h2>
<div class="info">
  {% for type, valeurs in dns.items() %}
  <strong>{{ type }}</strong> :
  {% for v in valeurs %}<span class="tag">{{ v }}</span>{% endfor %}<br>
  {% endfor %}
</div>

{% if sous_domaines %}
<h2>🔎 Sous-domaines</h2>
<div class="info">
  {% for sd in sous_domaines %}
  <span class="tag">{{ sd.sous_domaine }}</span> → {{ sd.ip }}<br>
  {% endfor %}
</div>
{% endif %}

<h2>⚠️ Vulnérabilités CVE</h2>
{% for service, cves in vulnerabilites.items() %}
<h3>{{ service }}</h3>
{% for cve in cves %}
<div class="cve {{ 'haute' if cve.score >= 7 else 'moyenne' }}">
  <strong>{{ cve.id }}</strong>
  <span class="score {{ '' if cve.score >= 7 else 'moyenne' }}">Score: {{ cve.score }}</span><br>
  {{ cve.desc }}
</div>
{% endfor %}
{% endfor %}

<footer>Rapport généré le {{ date }} — ReconTool v1.0 | Usage légal uniquement</footer>
</body>
</html>
"""

def generer_rapport(cible, ip, ports, dns, sous_domaines, vulnerabilites):
    template = Template(TEMPLATE)
    html = template.render(
        cible=cible,
        ip=ip,
        date=datetime.now().strftime("%Y-%m-%d %H:%M"),
        ports=ports,
        dns=dns,
        sous_domaines=sous_domaines,
        vulnerabilites=vulnerabilites
    )
    nom = f"rapport_{cible.replace('.', '_')}.html"
    with open(nom, "w") as f:
        f.write(html)
    print(f"[*] Rapport généré -> {nom}")
    return nom

if __name__ == "__main__":
    from port_scanner import scanner_cible
    from dns_lookup import lookup_dns, trouver_sous_domaines
    from cve_lookup import chercher_cve

    cible = "scanme.nmap.org"
    ip = "45.33.32.156"

    print("[*] Lancement du scan complet...\n")
    ports = scanner_cible(cible)
    dns = lookup_dns(cible)
    sous_domaines = trouver_sous_domaines(cible)

    vulnerabilites = {}
    for port in ports:
        if port["service"] == "SSH":
            version = port["banniere"].split("-")[2].split("_")[0] if "-" in port["banniere"] else "6.6"
            vulnerabilites["openssh " + version] = chercher_cve("openssh", version)
        elif port["service"] == "HTTP":
            vulnerabilites["apache 2.4.7"] = chercher_cve("apache", "2.4.7")

    generer_rapport(cible, ip, ports, dns, sous_domaines, vulnerabilites)
