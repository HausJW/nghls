""" Gegenprobe: in einem eigenen Prozess, mit einer kaputten `baseline.py`.


Der erste Versuch scheiterte, weil `baseline` im laufenden Prozess schon
importiert war - `PYTHONPATH` aendert das nicht mehr. Also: eine Kopie des
Tests, die die kaputte Datei DIREKT laedt.

: Die Datei kommt aus dem Arbeitsbaum (`../ui/baseline.py`), nicht aus

`/app`. Sonst prueft die Gegenprobe gegen das alte Image statt gegen den
Code, der gerade getestet wird. Der Anker ist der Gerätefilter in
`_geraete_filter()` - die eine Stelle, die "dieses Gerät" meint.
"""
import os
import subprocess
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
QUELLE = os.path.abspath(os.path.join(HIER, "..", "ui", "baseline.py"))
TESTDATEI = os.path.join(HIER, "test_baseline_fenster.py")

with open(QUELLE, encoding="utf-8") as f:
    s = f.read()

ALT = '    if not ip:\n        return {"match_all": {}}'
if ALT not in s:
    print("ANKER Filter fehlt")
    i = s.find("def _geraete_filter")
    print(repr(s[i:i + 500]))
    sys.exit(1)

kaputt = s.replace(
    ALT, ' if True: # Gegenprobe\n return {"match_all": {}}', 1)


# Eigener Ordner mit der kaputten Fassung
os.makedirs("/tmp/kaputt2", exist_ok=True)
with open("/tmp/kaputt2/baseline.py", "w", encoding="utf-8") as f:
    f.write(kaputt)

# Der Test, aber mit explizitem Laden der kaputten Datei
with open(TESTDATEI, encoding="utf-8") as f:
    test = f.read()
test_kaputt = test.replace(
    "import baseline as B  # noqa: E402",
    'import importlib.util as _ilu\n'
    '_spec = _ilu.spec_from_file_location("baseline", "/tmp/kaputt2/baseline.py")\n'
    'B = _ilu.module_from_spec(_spec)\n'
    '_spec.loader.exec_module(B)', 1)
with open("/tmp/kaputt2/test_baseline_fenster_kaputt.py", "w",
          encoding="utf-8") as f:
    f.write(test_kaputt)

print(" Test-Datei vorbereitet")
r = subprocess.run([sys.executable, "/tmp/kaputt2/test_baseline_fenster_kaputt.py"],
                   capture_output=True, text=True, timeout=120)
aus = (r.stdout or "") + (r.stderr or "")
fehl = [z for z in aus.splitlines() if z.startswith("FEHL")]
print(" exit:", r.returncode, "| FEHL-Zeilen:", len(fehl))
for z in fehl[:4]:
    print("  ", z[:90])
print()
print(" Gegenprobe:", "OK - der Test schlägt fehl, wenn der Filter fehlt"
      if r.returncode != 0 else "FEHL - Test bleibt grün")
sys.exit(0 if r.returncode != 0 else 1)
