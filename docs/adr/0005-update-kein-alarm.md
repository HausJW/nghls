# 0005 - Updates sind kein Alarm, Sicherungen schon

- **Status:** accepted
- **Datum:** 2026-12-09
- **Ticket:** 


## Kontext

Home-Assistant-Updates erzeugten Alarme, obwohl sie niemand zeitnah handeln
muss. Eine ausgebliebene PBS-Sicherung dagegen ist ein fehlender
Wiederherstellungspunkt - sie war aber nicht als eigenes Risiko abgebildet.
Beides sind Wartungsfragen, aber nur eines davon ist ein Ausfallrisiko.

## Entscheidung

**Update-Verfügbarkeit ist kein Alarm.** Sie bleibt als Fund bzw. Schwachstelle
sichtbar. **Ausbleibende Sicherungen sind ein Alarm** (`pbs_kein_lauf`), ebenso
verwaiste Sicherungen ohne Gerät (`pbs_verwaist`).

## Alternativen

- **Beides als Alarm, nur unterschiedlich schwer.** Verworfen: die Alarmliste
  verliert dann ihre Eigenschaft, „heute handeln“ zu bedeuten.
- **Beides als Hinweis.** Verworfen: eine ausgebliebene Sicherung merkt niemand,
  wenn sie nur in einer Liste unter 6.194 Funden steht.

## Folgen

- **Gut:** die Alarmliste enthält nur noch Dinge, die jemand zeitnah tun muss.
- **Schlecht:** Update-Verzug ist weniger sichtbar; er taucht in der
  Schwachstellenansicht auf, nicht in den Alarmen.
- **Offen:** ob ein *kritisches* Update (z. B. aktiv ausgenutzt) doch ein Alarm
  sein sollte, ist eine eigene Entscheidung und noch nicht getroffen.

## Belege

- `ab2c39d` : HA-Updates kein Alarm mehr, Backup-Regel ergänzt

