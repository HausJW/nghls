# 0002 - Risikopunkte bei 100 gedeckelt, Rohwert bleibt sichtbar

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:** 


## Kontext

Jede Regel hatte einen eigenen Deckel (3 × Gewicht), aber die Summe über alle
Regeln war unbegrenzt. Ein Windows-Rechner mit 279 Funden aus rund 90 Sigma-
Regeln kam auf **2658 Punkte**, die übrigen Geräte lagen zwischen 0,4 und 120.
Die Zahl war nicht mehr lesbar, und die rollenabhängigen Schwellen (40 für
Server, 50 für Clients, 60 für unbekannte Geräte) bedeuteten für solche Geräte
nichts.

## Entscheidung

Die Gesamtpunkte werden bei **100** gedeckelt (`RISK_MAX_POINTS`, einstellbar).
Der ungedeckelte Wert bleibt als `points_raw` gespeichert und wird angezeigt:
In Listen steht „100+“, auf der Detailseite „bei 100 gedeckelt“, der Rohwert im
Tooltip. Die Stufen-Schwellen bleiben unverändert gültig.

## Alternativen

- **Weiche Stauchung** (z. B. 100·x/(x+100)). Verworfen: ein Gerät mit 40
  Rohpunkten wäre unter die Schwelle „mittel“ gerutscht, obwohl sich an der
  Lage nichts geändert hat.
- **Deckel je Regel-Familie.** Verworfen: verschiebt das Problem, statt es zu
  lösen - viele Familien summieren sich genauso.
- **Nichts tun, nur Anzeige kürzen.** Verworfen: dann rechnen Sortierung und
  Schwellen weiter mit einer Zahl, die niemand mehr einordnen kann.

## Folgen

- **Gut:** 100 ist die Obergrenze, „100+“ ist ehrlich. Zwei Geräte mit 120 und
  2658 Rohpunkten sind beide „am Anschlag“ - was operativ stimmt.
- **Schlecht:** oberhalb von 100 ist keine Differenzierung mehr möglich. Wer
  „wie schlimm genau“ braucht, muss den Rohwert lesen.
- **Offen:** ob 100 der richtige Deckel ist, ist eine Produktentscheidung, keine
  technische. Der Wert ist deshalb eine Einstellung, kein Literal.

## Belege

- `2249542` : Deckel eingebaut, `points_raw` und `gedeckelt` ergänzt

- `ui/risk.py`, Einstellung `RISK_MAX_POINTS`
