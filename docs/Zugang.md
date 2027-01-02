# Zugang zu NGHLS

NGHLS hört auf einem Port und zeigt eine Web-Oberfläche. Wie du dorthin
kommst, entscheidest du. Drei Wege - jeder für sich vollständig, keiner
setzt die Infrastruktur eines anderen voraus.

Am Ende jedes Wegs steht, was dann in `PUBLIC_URL` gehört.

---

## Weg 1 - nur im LAN

Der einfachste Weg. Nichts einzurichten.

```
http://192.0.2.50:8080
```

Ersetze die Adresse durch die deines Rechners, auf dem NGHLS läuft.

```
PUBLIC_URL=
```

Leer lassen. NGHLS erkennt die Adresse aus der Anfrage und schreibt sie in
die Agenten-Anleitung. **Das ist kein Fehler** - für eine Installation im
eigenen Netz ist es der Normalfall.

**Nachteil:** Agenten, die von einem anderen Rechner kommen, brauchen die
IP. Ein Name wäre schöner, ist aber nicht nötig.

---

## Weg 2 - eigener Name im LAN

Ein Name statt einer IP. Dafür brauchst du zwei Dinge: einen DNS-Eintrag
und einen Reverse Proxy.

### 2a. DNS-Eintrag

Der Name muss auf die IP zeigen. Je nachdem, was du hast:

| Wo | Wie |
|---|---|
| **Pi-hole** | *Local DNS → DNS Records*: `nghls.home` → `192.0.2.50` |
| **AdGuard Home** | *Filters → DNS rewrites*: `nghls.home` → `192.0.2.50` |
| **Fritzbox** | *Heimnetz → Netzwerk → Netzwerkverbindungen → Gerät → Namen* - nur für Gerätenamen, kein freier Name |
| **`/etc/hosts`** | eine Zeile je Rechner: `192.0.2.50  nghls.home` |

Bei `/etc/hosts` muss der Eintrag auf **jedem** Rechner stehen, der den
Namen nutzen soll - auch auf den Rechnern, die den Agenten installieren.

### 2b. Reverse Proxy

NGHLS selbst spricht HTTP. Ein Proxy davor macht daraus einen Namen mit
TLS. **Ein einzelner Name genügt** - du brauchst kein Wildcard-Zertifikat.

#### Variante Caddy (drei Zeilen)

Caddy holt das Zertifikat selbst, wenn der Name öffentlich auflöst. Im LAN
nutzt es ein internes Zertifikat:

```
nghls.home {
    reverse_proxy 192.0.2.50:8080
}
```

Starten, fertig. Caddy lauscht auf 443 und leitet an NGHLS weiter.

#### Variante Nginx Proxy Manager

Ein grafischer Weg, wenn du schon einen NPM laufen hast:

1. *Hosts → Proxy Hosts → Add Proxy Host*
2. **Domain Names:** `nghls.home`
3. **Forward Hostname:** `192.0.2.50`, **Forward Port:** `8080`
4. **Scheme:** `http`
5. *SSL*-Reiter: Zertifikat wählen (bei NPM: *Request a new SSL
   Certificate*; im LAN funktioniert auch ein selbstsigniertes)
6. Speichern

#### Variante nginx von Hand

```nginx
server {
    listen 443 ssl;
    server_name nghls.home;

    ssl_certificate     /etc/ssl/certs/nghls.crt;
    ssl_certificate_key /etc/ssl/private/nghls.key;

    location / {
        proxy_pass http://192.0.2.50:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

**Wichtig:** `X-Forwarded-Proto` mitsenden. Ohne diese Zeile weiß NGHLS
nicht, dass die Anfrage über TLS kam - und die Warnung unter *Einstellungen
→ Erreichbarkeit* meldet dann fälschlich einen unverschlüsselten Zugang.

### Was `PUBLIC_URL` dann ist

```
PUBLIC_URL=https://nghls.home
```

Schema **und** Name, kein Pfad, kein `/` am Ende.

**Wenn du nur einen Port statt einer Subdomain nutzt** (`http://192.0.2.50:8080`),
kann `PUBLIC_URL` auch leer bleiben - dann funktioniert alles wie in Weg 1.

---

## Weg 3 - von außen

Die Oberfläche ist durch Anmeldung geschützt: Passwort ab der ersten
Einrichtung (scrypt-Hash, Sperre nach fünf Fehlversuchen), Sitzungscookie
12 Stunden. Trotzdem gehört ein Dienst, der von außen erreichbar ist, hinter
TLS und eine zweite Schranke. Nimm einen der zwei Wege:

### 3a. Cloudflare Tunnel

Der Tunnel kommt von innen nach außen. Kein Port in deiner Firewall wird
geöffnet.

```
cloudflared tunnel --url http://192.0.2.50:8080
```

Cloudflare gibt dir eine Adresse wie `https://random-name.trycloudflare.com`.
Für einen festen Namen: einen benannten Tunnel anlegen und in Cloudflare
DNS darauf zeigen lassen.

**Sperre davor:** Cloudflare Access - eine Regel, die nur deine eigene
Anmeldung durchlässt. Ohne sie steht nur die Anmeldung der Oberfläche davor.

### 3b. VPN

Der saubere Weg. Du baust eine VPN-Verbindung in dein Netz und rufst NGHLS
dann über seinen internen Namen auf - wie in Weg 2.

WireGuard auf dem Router oder einem kleinen Rechner, ein Peer für dein
Gerät, fertig. Nichts ist von außen sichtbar.

### Was `PUBLIC_URL` dann ist

```
PUBLIC_URL=https://nghls.example.com
```

Bei einem Tunnel: die Adresse, die Cloudflare dir gibt.
Bei VPN: der interne Name - dann ändert sich an Weg 2 nichts.

---

## Nach dem Setzen

Einstellungen → **Erreichbarkeit** zeigt drei Zeilen:

```
So erreichst du NGHLS gerade:   https://nghls.home
Öffentlicher Name (PUBLIC_URL): https://nghls.home
Agenten melden sich an:         https://nghls.home/ingest/host
```

Die dritte Zeile ist die, die im Agenten-Zip landet. Wenn sie nicht stimmt,
melden sich die Agenten an der falschen Adresse - und du siehst sie nie.

**Zwei Hinweise, die oft übersehen werden:**

- `PUBLIC_URL` mit `http://`, während die Oberfläche über `https://` läuft:
  NGHLS zeigt einen Hinweis, blockiert aber nicht. Der Name ist dann
  unverschlüsselt, während der Rest der Seite es nicht ist.
- Agenten brauchen die **Ingest-Adresse**, nicht die Oberfläche. Sie ist
  `PUBLIC_URL` + `/ingest/host`, auf Port 8090. Wenn dein Proxy nur 8080
  weiterleitet, erreichen die Agenten den Ingest-Dienst nicht - dann
  brauchst du eine zweite Regel für `/ingest/`.

---

## Kurzfassung

| Weg | DNS | Proxy | `PUBLIC_URL` |
|---|---|---|---|
| Nur LAN | - | - | leer |
| Name im LAN | ja | ja | `https://name.lan` |
| Von außen | ja | Tunnel oder VPN | die äußere Adresse |

Kein Wildcard-Zertifikat nötig. Kein bestimmter Proxy nötig. NGHLS zeigt
den Namen, den es hat - TLS macht der Proxy davor.

## Mehrere DNS-Quellen (AdGuard, Pi-hole)

Der Sammler liest eine Liste statt eines Einzelwerts. Sie steht in
`config/dns_quellen.json` (nicht in `quellen.env`), Reihenfolge zaehlt: die
erste Quelle gewinnt bei der Entdopplung.

```json
{"quellen": [
  {"id": "adguard", "art": "adguard", "name": "AdGuard Zuhause",
   "url": "https://adguard.home", "user": "admin", "pass": "…", "aktiv": true},
  {"id": "adguard-keller", "art": "adguard", "name": "AdGuard Keller",
   "url": "https://adguard-keller.home", "user": "admin", "pass": "…", "aktiv": true},
  {"id": "pihole-1", "art": "pihole", "name": "Pi-hole Primary",
   "url": "http://pihole1.home", "pass": "…", "aktiv": true}
]}
```

- `id` ist die Kennung am Datensatz (`quelle`), `art` die Sorte
  (`adguard`/`pihole`), `aktiv: false` pausiert eine Quelle.
- Fehlt die Datei, wird aus `quellen.env` migriert - eine Quelle je Sorte mit
  den ids `adguard` und `pihole`, damit bestehende Wasserstaende passen.
- Stehen in `quellen.env` Quellen, die in der Datei fehlen, werden sie
  ignoriert; der Sammler schreibt das einmal ins Protokoll.
- Jede Quelle hat einen eigenen Wasserstand. Faellt eine aus, laufen die
  anderen weiter (Fehler steht als `[adguard] <url>: …` im Protokoll).
- Dieselbe Abfrage von zwei Resolvern wird nicht doppelt gezaehlt: der
  zweite Treffer bekommt `dublette: true`.
