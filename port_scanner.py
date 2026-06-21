import socket
import concurrent.futures
import time

def scanner_port(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        resultat = s.connect_ex((ip, port))
        s.close()
        return port if resultat == 0 else None
    except:
        return None

def grabber_banniere(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((ip, port))
        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banniere = s.recv(1024).decode("utf-8", errors="ignore").strip()
        s.close()
        return banniere[:200]
    except:
        return "N/A"

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt"
}

def scanner_cible(ip, ports=None):
    if ports is None:
        ports = list(SERVICES.keys())

    print(f"\n[*] Scan de {ip} sur {len(ports)} ports...")
    debut = time.time()
    ports_ouverts = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        resultats = executor.map(lambda p: scanner_port(ip, p), ports)

    for port, resultat in zip(ports, resultats):
        if resultat:
            service = SERVICES.get(port, "Inconnu")
            banniere = grabber_banniere(ip, port)
            ports_ouverts.append({
                "port": port,
                "service": service,
                "banniere": banniere
            })
            print(f"  [OUVERT] {port}/tcp  {service:<12} {banniere[:80]}")

    duree = time.time() - debut
    print(f"\n[*] Scan terminé en {duree:.1f}s — {len(ports_ouverts)} port(s) ouvert(s)")
    return ports_ouverts

if __name__ == "__main__":
    cible = "scanme.nmap.org"
    resultats = scanner_cible(cible)
    print("\nRécapitulatif :")
    for r in resultats:
        print(f"  Port {r['port']} ({r['service']}) — bannière : {r['banniere'][:60]}")
