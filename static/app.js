(function () {
  // ---- Menu mobile (hamburger) ----
  var navToggle = document.querySelector('.nav-toggle');
  var navLinks = document.getElementById('nav-links');
  if (navToggle && navLinks) {
    navToggle.addEventListener('click', function () {
      var open = navLinks.classList.toggle('open');
      navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  // ---- Aperçu d'une image avant envoi ----
  document.querySelectorAll('input[type=file][data-preview]').forEach(function (input) {
    input.addEventListener('change', function () {
      var target = document.getElementById(input.getAttribute('data-preview'));
      if (!target) return;
      target.innerHTML = '';
      var file = input.files && input.files[0];
      if (!file) return;
      var img = document.createElement('img');
      img.className = 'preview-img';
      img.src = URL.createObjectURL(file);
      target.appendChild(img);
    });
  });

  // ---- Filtres de la galerie par rubrique ----
  var chips = document.querySelectorAll('[data-filter]');
  var cards = document.querySelectorAll('[data-rubrique]');
  chips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      var f = chip.getAttribute('data-filter');
      chips.forEach(function (c) { c.classList.remove('active'); });
      chip.classList.add('active');
      cards.forEach(function (card) {
        var show = (f === '*' || card.getAttribute('data-rubrique') === f);
        card.style.display = show ? '' : 'none';
      });
    });
  });

  // ---- Lightbox (agrandir une photo) ----
  var lb = document.getElementById('lightbox');
  if (lb) {
    var lbImg = lb.querySelector('img');
    var close = function () { lb.classList.remove('open'); lbImg.src = ''; };
    document.querySelectorAll('[data-full]').forEach(function (el) {
      el.addEventListener('click', function () {
        lbImg.src = el.getAttribute('data-full');
        lb.classList.add('open');
      });
    });
    lb.addEventListener('click', close);
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') close(); });
  }

  // ---- Recherche des commandes (admin) ----
  var search = document.getElementById('order-search');
  if (search) {
    search.addEventListener('input', function () {
      var q = search.value.toLowerCase();
      document.querySelectorAll('[data-order]').forEach(function (row) {
        row.style.display = row.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none';
      });
    });
  }
})();
