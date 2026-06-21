# Base CVE locale — versions connues vulnérables
CVE_BASE = {
    "openssh": [
        {"id": "CVE-2016-0777", "score": 4.0, "versions": ["6.6", "6.7", "6.8"],
         "desc": "Information disclosure via roaming feature in OpenSSH client"},
        {"id": "CVE-2016-6515", "score": 7.8, "versions": ["6.6", "7.0", "7.1"],
         "desc": "DoS via crafted password string in OpenSSH sshd"},
        {"id": "CVE-2015-5600", "score": 8.5, "versions": ["6.6", "6.7"],
         "desc": "MaxAuthTries bypass allows brute force attacks"},
    ],
    "apache": [
        {"id": "CVE-2017-7679", "score": 7.5, "versions": ["2.4.7", "2.4.10"],
         "desc": "mod_mime buffer overread allows remote code execution"},
        {"id": "CVE-2017-7668", "score": 7.5, "versions": ["2.4.7", "2.4.25"],
         "desc": "ap_find_token buffer overread vulnerability"},
        {"id": "CVE-2014-0226", "score": 6.8, "versions": ["2.4.7"],
         "desc": "Race condition in mod_status allows heap buffer overflow"},
    ]
}

def chercher_cve(logiciel, version):
    print(f"\n[*] Recherche CVE pour : {logiciel} {version}")
    cle = logiciel.lower()
    trouves = []

    for cve in CVE_BASE.get(cle, []):
        if any(version.startswith(v) for v in cve["versions"]):
            trouves.append(cve)
            severite = "CRITIQUE" if cve["score"] >= 9 else "HAUTE" if cve["score"] >= 7 else "MOYENNE"
            print(f"  [{cve['id']}] Score: {cve['score']} ({severite})")
            print(f"    {cve['desc']}\n")

    if not trouves:
        print("  Aucun CVE connu pour cette version")
    return trouves

if __name__ == "__main__":
    services_detectes = [
        ("openssh", "6.6.1"),
        ("apache", "2.4.7"),
    ]

    tous_cves = {}
    for logiciel, version in services_detectes:
        cves = chercher_cve(logiciel, version)
        tous_cves[f"{logiciel} {version}"] = cves

    print("=== RÉSUMÉ ===")
    for service, cves in tous_cves.items():
        print(f"{service} : {len(cves)} CVE(s) trouvé(s)")
