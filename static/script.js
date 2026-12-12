// Shared behaviour for every page:
//  - the mobile menu (hamburger button)
//  - opening the Account menu by tapping, not just hovering (touchscreens can't hover)
//  - labelling table cells so tables can show as cards on small screens
(function () {
    // ---- Mobile menu ----
    var toggle = document.querySelector('.nav-toggle');
    var nav = document.getElementById('site-nav');
    if (toggle && nav) {
        toggle.addEventListener('click', function () {
            var open = document.body.classList.toggle('nav-open');
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
        });
    }

    // ---- Account dropdown: tap or keyboard to open ----
    var dropdowns = document.querySelectorAll('.dropdown');
    dropdowns.forEach(function (dropdown) {
        var label = dropdown.querySelector('.dropdown-toggle');
        if (!label) return;
        label.setAttribute('role', 'button');
        label.setAttribute('tabindex', '0');
        label.setAttribute('aria-haspopup', 'true');
        function flip(event) {
            event.stopPropagation();
            dropdown.classList.toggle('open');
        }
        label.addEventListener('click', flip);
        label.addEventListener('keydown', function (event) {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                flip(event);
            }
        });
    });
    document.addEventListener('click', function () {
        dropdowns.forEach(function (d) { d.classList.remove('open'); });
    });

    // ---- Keep jumped-to sections (e.g. /medications#allergies) below the sticky header ----
    var header = document.querySelector('header');
    function setHeaderHeight() {
        if (header && !document.body.classList.contains('nav-open')) {
            document.documentElement.style.setProperty('--header-height', header.offsetHeight + 'px');
        }
    }
    function scrollToHashTarget() {
        if (!location.hash) return;
        var target = document.getElementById(location.hash.slice(1));
        if (target) target.scrollIntoView();
    }
    setHeaderHeight();
    window.addEventListener('resize', setHeaderHeight);
    // The logo image and web font can change the header's height once loaded
    window.addEventListener('load', function () {
        setHeaderHeight();
        scrollToHashTarget();
    });

    // ---- Table cell labels (used by the card layout on phones) ----
    document.querySelectorAll('table.summary-table').forEach(function (table) {
        var headers = Array.prototype.map.call(table.querySelectorAll('thead th'), function (th) {
            return th.textContent.trim();
        });
        table.querySelectorAll('tbody tr').forEach(function (row) {
            var column = 0;
            Array.prototype.forEach.call(row.children, function (cell) {
                var span = cell.colSpan || 1;
                if (span === 1 && headers[column]) {
                    cell.setAttribute('data-label', headers[column]);
                    // Keep a cell's contents together as one value next to its label
                    if (!cell.classList.contains('action-cell') && !cell.querySelector('.cell-value')) {
                        var value = document.createElement('span');
                        value.className = 'cell-value';
                        while (cell.firstChild) value.appendChild(cell.firstChild);
                        cell.appendChild(value);
                    }
                }
                column += span;
            });
        });
    });
})();
