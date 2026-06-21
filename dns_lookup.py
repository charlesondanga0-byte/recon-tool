import dns.resolver
import socket

def lookup_dns(domaine):
    print(f"\n[*] Lookup DNS pour : {domaine}")
    resultats = {}

    # Résolution IP
    try:
        ip = socket.gethostbyname(domaine)
        resultats["A"] = [ip]
        print(f"  [A]     {ip}")
    except:
        print(f"  [A]     Aucun enregistrement")

    # Enregistrements DNS
    for type_rec in ["MX", "NS", "TXT"]:
        try:
            reponses = dns.resolver.resolve(domaine, type_rec)
            resultats[type_rec] = [str(r) for r in reponses]
            for r in reponses:
                print(f"  [{type_rec:<4}]  {str(r)[:80]}")
        except:
            print(f"  [{type_rec:<4}]  Aucun enregistrement")

    return resultats

def trouver_sous_domaines(domaine):
    print(f"\n[*] Recherche de sous-domaines pour : {domaine}")
    sous_domaines = ["www", "mail", "ftp", "admin", "vpn", "dev",
                     "api", "test", "staging", "portal", "remote"]
    trouves = []

    for sd in sous_domaines:
        cible = f"{sd}.{domaine}"
        try:
            ip = socket.gethostbyname(cible)
            print(f"  [TROUVÉ] {cible:<35} -> {ip}")
            trouves.append({"sous_domaine": cible, "ip": ip})
        except:
            pass

    if not trouves:
        print("  Aucun sous-domaine trouvé")
    return trouves

if __name__ == "__main__":
    domaine = "nmap.org"
    dns_info = lookup_dns(domaine)
    sous_domaines = trouver_sous_domaines(domaine)
