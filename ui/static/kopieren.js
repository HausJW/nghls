/* : Kopieren ohne Bibliothek. Ein Listener für alle Knöpfe.

   Fällt auf execCommand zurück, wenn die Zwischenablage-API fehlt
   (ältere Browser, kein HTTPS). */
(function () {
  document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-kopieren]');
    if (!b) return;
    var text = b.getAttribute('data-kopieren') || '';
    var alt = b.textContent;
    function fertig() {
      b.textContent = b.getAttribute('data-kopiert') || 'OK';
      setTimeout(function () { b.textContent = alt; }, 2000);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(fertig, function () {});
      return;
    }
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); fertig(); } catch (err) {}
    document.body.removeChild(ta);
  });
})();
