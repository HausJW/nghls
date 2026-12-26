""" (Texte) - FRITZ!Box muss in Frage und Erkennung vorkommen.


Die FRITZ!Box ist eine unterstützte Quelle, fehlte aber in der Frage des
Assistenten und in der Wortliste, mit der Antworten ausgewertet werden.
Ein Netz mit nur einer Box und einem Resolver muss sie nennen können.
"""
import sys

sys.path.insert(0, "/src/ui")

import einrichtung_assistent as ea

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


frage = ea.DEFAULT_FRAGEN[1]
check("Frage nennt die FRITZ!Box", "FRITZ!Box" in frage, frage)
check("Frage nennt weiter UniFi", "UniFi" in frage)
check("Frage nennt weiter Pi-hole", "Pi-hole" in frage)

check("„FRITZ!Box“ wird erkannt",
      "fritzbox" in ea.quellen_aus_text("Ich habe nur eine FRITZ!Box"))
check("„Fritz Box“ ohne Ausrufezeichen wird erkannt",
      "fritzbox" in ea.quellen_aus_text("nur fritz box"))
check("AVM wird erkannt",
      "fritzbox" in ea.quellen_aus_text("AVM Router"))
check("Box und Resolver zusammen",
      set(ea.quellen_aus_text("FRITZ!Box und Pi-hole"))
      == {"fritzbox", "pihole"},
      ea.quellen_aus_text("FRITZ!Box und Pi-hole"))
check("ohne Box keine falsche Quelle",
      "fritzbox" not in ea.quellen_aus_text("nur UniFi"))

sys.exit(0 if ok else 1)
