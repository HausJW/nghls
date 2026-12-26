/* : Übersicht als freies Raster — GridStack (lokal mitgeliefert, MIT).

   Position frei, Breite und Höhe an der Ecke; die Höhe kann je Kachel dem
   Inhalt folgen ("auto") oder von Hand gesetzt sein.
   Gespeichert wird je Ansicht über PUT /api/dashboard/<slug>. Ohne Anmeldung
   sind Ansichten geteilt; die Standard-Ansicht bleibt im Code. */
(function () {
  const DASH = window.DASH || {};
  const gridEl = document.getElementById('dashboard');
  if (!gridEl) return;

  // Ansicht wechseln (ohne Bearbeiten-Modus neu laden)
  const auswahl = document.getElementById('dash-ansicht');
  if (auswahl) {
    auswahl.addEventListener('change', function () {
      location.href = '/?ansicht=' + encodeURIComponent(auswahl.value);
    });
  }

  // Ohne GridStack (Skript fehlt) bleiben die Kacheln als Block untereinander.
  if (!window.GridStack) return;
  gridEl.classList.add('grid-stack');
  if (DASH.edit) gridEl.classList.add('edit');
  const gs = window.GridStack.init({
    column: 12,
    cellHeight: 60,
    margin: 14,
    animate: true,               // bewegt sich weich, nicht springend
    float: true,                 // frei platzieren: nichts rutscht von selbst hoch
    staticGrid: !DASH.edit,
    draggable: {handle: '[data-drag]'},
    resizable: {handles: 'se'},  // Ecke unten rechts: Breite und Höhe
    alwaysShowResizeHandle: true,
    columnOpts: {breakpoints: [{w: 1100, c: 1}]}
  }, gridEl);

  // Je Kachel: Höhe automatisch aus dem Inhalt (Standard) oder von Hand.
  const auto = {};
  (DASH.widgets || []).forEach(function (w) {
    auto[w.id] = w.auto !== false;
  });

  // Höhe aus dem echten Inhalt: Item-Höhe = h * cellHeight, der Inhalt ist
  // um den Rand eingerückt. `scrollHeight` bleibt die natürliche Höhe, auch
  // wenn die Kachel gerade zu klein ist.
  function hoeheAnInhalt(el) {
    if (auto[el.dataset.widget] === false) return;
    const inhalt = el.querySelector('.grid-stack-item-content');
    if (!inhalt) return;
    const zelle = gs.getCellHeight(true) || 60;
    const rand = 2 * (parseFloat(String(gs.getMargin() ?? 14)) || 0);
    // Naturhöhe aus den Kindern: scrollHeight wäre nie kleiner als die
    // aktuelle Kachel, eine zu große Kachel würde also nie schrumpfen.
    let nat = 0;
    for (const kind of inhalt.children) {
      const st = getComputedStyle(kind);
      nat += kind.getBoundingClientRect().height
           + (parseFloat(st.marginTop) || 0)
           + (parseFloat(st.marginBottom) || 0);
    }
    const n = Math.max(2, Math.ceil((nat + rand) / zelle));
    if (el.gridstackNode && el.gridstackNode.h !== n) {
      gs.update(el, {h: n});
    }
  }
  function alleHoehen() {
    gridEl.querySelectorAll('.grid-stack-item').forEach(hoeheAnInhalt);
  }
  requestAnimationFrame(alleHoehen);
  window.addEventListener('load', alleHoehen);
  let rTimer = null;
  window.addEventListener('resize', function () {
    clearTimeout(rTimer);
    rTimer = setTimeout(alleHoehen, 150);
  });

  if (!DASH.edit) return;

  const slug = DASH.slug || 'standard';
  const status = document.getElementById('dash-status');
  let timer = null;
  let bereit = false;   // Aufbau und automatische Höhen nicht als Nutzeraktion werten
  setTimeout(function () { bereit = true; }, 800);

  function melden(text, fehler) {
    if (!status) return;
    status.textContent = text;
    status.classList.toggle('fehler', !!fehler);
  }

  function layoutJetzt() {
    const pos = {};
    gridEl.querySelectorAll('.grid-stack-item').forEach(function (el) {
      const n = el.gridstackNode || {};
      const x = n.x !== undefined ? n.x : (parseInt(el.getAttribute('gs-x'), 10) || 0);
      const y = n.y !== undefined ? n.y : (parseInt(el.getAttribute('gs-y'), 10) || 0);
      const w = n.w !== undefined ? n.w : (parseInt(el.getAttribute('gs-w'), 10) || 6);
      const h = n.h !== undefined ? n.h : (parseInt(el.getAttribute('gs-h'), 10) || 2);
      pos[el.dataset.widget] = {id: el.dataset.widget, x: x, y: y, w: w, h: h,
                                hidden: false,
                                auto: auto[el.dataset.widget] !== false};
    });
    return (DASH.widgets || []).map(function (w) {
      return pos[w.id] || {id: w.id, x: w.x, y: w.y, w: w.w, h: w.h,
                           hidden: true, auto: auto[w.id] !== false};
    });
  }

  function schicke(liste) {
    return fetch('/api/dashboard/' + encodeURIComponent(slug), {
      method: 'PUT',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: DASH.name || slug, widgets: liste})
    }).then(function (r) {
      if (!r.ok) return r.text().then(function (t) { throw new Error(t); });
      return r.json();
    });
  }

  function speichern() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      schicke(layoutJetzt()).then(function () {
        const jetzt = new Date();
        melden(tr('saved', {time: jetzt.toLocaleTimeString(
          window.NGHLS.locale, {hour: '2-digit', minute: '2-digit'})}));
      }).catch(function (e) {
        melden(tr('not_saved', {error: String(e).slice(0, 90)}), true);
      });
    }, 250);
  }

  gs.on('change', function () {
    if (bereit) speichern();
  });

  // Nach dem Ziehen an der Ecke zeigt das Feld die echte Breite (sonst stand
  // dort weiter der alte Wert, z. B. „¼ breit" bei vier Spalten).
  function zeigeBreite(el) {
    const sel = el.querySelector('[data-act="size"]');
    if (!sel) return;
    const w = (el.gridstackNode || {}).w;
    if (w === undefined) return;
    if (!Array.prototype.some.call(sel.options, function (o) {
      return o.value === String(w);
    })) {
      const opt = document.createElement('option');
      opt.value = String(w);
      opt.textContent = tr('width_value', {w: w});
      sel.appendChild(opt);
    }
    sel.value = String(w);
  }

  // Von Hand an der Ecke gezogen: dann nicht mehr automatisch nachziehen.
  let resStart = null;
  gs.on('resizestart', function (e, el) {
    const n = el.gridstackNode || {};
    resStart = {id: el.dataset.widget, w: n.w, h: n.h};
  });
  gs.on('resizestop', function (e, el) {
    const n = el.gridstackNode || {};
    const id = el.dataset.widget;
    if (resStart && resStart.id === id) {
      if (n.h !== resStart.h) {
        auto[id] = false;                       // Höhe ist jetzt gewollt
      } else if (n.w !== resStart.w && auto[id] !== false) {
        hoeheAnInhalt(el);
      }
    }
    resStart = null;
    zeigeBreite(el);
    if (bereit) speichern();
  });

  // Breite im Feld ändern (die Ecke kann dasselbe)
  gridEl.addEventListener('change', function (e) {
    const el = e.target.closest('.grid-stack-item');
    if (!el || !e.target.matches('[data-act="size"]')) return;
    gs.update(el, {w: parseInt(e.target.value, 10)});
    hoeheAnInhalt(el);
    speichern();
  });

  // Griff antippen und mit den Pfeiltasten zellenweise schieben — genauer als
  // Ziehen, und es geht auch ohne Maus.
  gridEl.addEventListener('keydown', function (e) {
    const griff = e.target.closest('[data-drag]');
    if (!griff) return;
    const el = griff.closest('.grid-stack-item');
    if (!el) return;
    const n = el.gridstackNode || {};
    let dx = 0;
    let dy = 0;
    if (e.key === 'ArrowLeft') dx = -1;
    else if (e.key === 'ArrowRight') dx = 1;
    else if (e.key === 'ArrowUp') dy = -1;
    else if (e.key === 'ArrowDown') dy = 1;
    else return;
    e.preventDefault();
    gs.update(el, {x: (n.x || 0) + dx, y: (n.y || 0) + dy});
    hoeheAnInhalt(el);
    speichern();
  });

  gridEl.addEventListener('click', function (e) {
    const el = e.target.closest('.grid-stack-item');
    if (!el) return;

    // Höhe wieder an den Inhalt binden
    if (e.target.closest('button[data-act="fit"]')) {
      auto[el.dataset.widget] = true;
      hoeheAnInhalt(el);
      speichern();
      return;
    }

    // Ausblenden: aus dem Raster nehmen, Position bleibt gespeichert
    if (e.target.closest('button[data-act="hide"]')) {
      const liste = layoutJetzt();
      liste.forEach(function (w) {
        if (w.id === el.dataset.widget) w.hidden = true;
      });
      schicke(liste).then(function () { location.reload(); })
        .catch(function (err) {
          melden(tr('not_saved', {error: String(err).slice(0, 90)}), true);
        });
    }
  });

  // Einblenden aus der Leiste — an der zuletzt gespeicherten Stelle
  document.querySelectorAll('[data-unhide]').forEach(function (knopf) {
    knopf.addEventListener('click', function () {
      const id = knopf.dataset.unhide;
      const liste = layoutJetzt();
      liste.forEach(function (w) { if (w.id === id) w.hidden = false; });
      schicke(liste).then(function () { location.reload(); })
        .catch(function (err) {
          melden(tr('not_saved', {error: String(err).slice(0, 90)}), true);
        });
    });
  });

  // Auf die Vorgabe aus dem Code zurücksetzen
  const zurueck = document.getElementById('dash-reset');
  if (zurueck) {
    zurueck.addEventListener('click', function () {
      if (!window.confirm(tr('reset_confirm'))) return;
      schicke(DASH.standard || []).then(function () { location.reload(); })
        .catch(function (e) {
          melden(tr('not_saved', {error: String(e).slice(0, 90)}), true);
        });
    });
  }

  // Ansicht löschen (die Standard-Ansicht bietet der Server nicht an)
  const loeschen = document.getElementById('dash-loeschen');
  if (loeschen) {
    loeschen.addEventListener('click', function () {
      if (!window.confirm(tr('delete_confirm', {name: DASH.name || slug}))) return;
      fetch('/api/dashboard/' + encodeURIComponent(slug), {method: 'DELETE'})
        .then(function (r) {
          if (!r.ok) return r.text().then(function (t) { throw new Error(t); });
          location.href = '/?ansicht=standard';
        })
        .catch(function (e) {
          melden(tr('not_deleted', {error: String(e).slice(0, 90)}), true);
        });
    });
  }

  // Neue Ansicht anlegen: kopiert den aktuellen Aufbau unter neuem Namen
  const neuKnopf = document.getElementById('dash-neu');
  const form = document.getElementById('dash-neu-form');
  if (neuKnopf && form) {
    neuKnopf.addEventListener('click', function () { form.hidden = !form.hidden; });
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const name = form.querySelector('input[name="name"]').value.trim();
      const neu = name.toLowerCase()
        .replace(/ä/g, 'ae').replace(/ö/g, 'oe')
        .replace(/ü/g, 'ue').replace(/ß/g, 'ss')
        .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
      if (!neu) { melden(tr('name_missing'), true); return; }
      fetch('/api/dashboard/' + encodeURIComponent(neu), {
        method: 'PUT',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name: name, widgets: layoutJetzt()})
      }).then(function (r) {
        if (!r.ok) return r.text().then(function (t) { throw new Error(t); });
        location.href = '/?ansicht=' + encodeURIComponent(neu) + '&bearbeiten=1';
      }).catch(function (err) {
        melden(tr('not_created', {error: String(err).slice(0, 90)}), true);
      });
    });
  }
})();
