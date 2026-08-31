// ForensIQ landing page -- minimal, purposeful JS only:
// (1) mobile nav toggle, (2) closing that menu on link click / outside
// click / Escape, (3) one-shot scroll-triggered reveal for section content
// and the chain-motif figures (hero / pipeline / dividers). All motion is
// CSS-driven (see styles.css); this file only ever toggles the classes
// that gate it, and only when prefers-reduced-motion allows it -- with JS
// disabled or motion reduced, every .reveal / .chain-motif element stays
// in its default, fully-visible CSS state (no page content depends on
// this script running).
(function () {
  var toggle = document.getElementById('navToggle');
  var links = document.getElementById('navLinks');
  if (!toggle || !links) return;

  function setOpen(open) {
    links.classList.toggle('open', open);
    toggle.setAttribute('aria-expanded', String(open));
  }

  toggle.addEventListener('click', function () {
    setOpen(!links.classList.contains('open'));
  });

  links.querySelectorAll('a').forEach(function (a) {
    a.addEventListener('click', function () { setOpen(false); });
  });

  document.addEventListener('click', function (ev) {
    if (!links.classList.contains('open')) return;
    if (links.contains(ev.target) || toggle.contains(ev.target)) return;
    setOpen(false);
  });

  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape') setOpen(false);
  });
})();

(function () {
  var motionOk = window.matchMedia && window.matchMedia('(prefers-reduced-motion: no-preference)').matches;
  if (!motionOk || typeof IntersectionObserver === 'undefined') return;

  document.body.classList.add('js-reveal-ready');

  function revealOnce(selector, className) {
    var els = document.querySelectorAll(selector);
    if (!els.length) return;
    var observer = new IntersectionObserver(function (entries, obs) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        entry.target.classList.add(className);
        obs.unobserve(entry.target);
      });
    }, { threshold: 0.15, rootMargin: '0px 0px -40px 0px' });
    els.forEach(function (el) { observer.observe(el); });
  }

  revealOnce('.reveal', 'reveal-in');
  revealOnce('.chain-motif', 'figure-in');
})();
