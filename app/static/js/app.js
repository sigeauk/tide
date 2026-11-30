/**
 * TIDE Application JavaScript
 * 
 * Handles:
 * - HTMX configuration and events
 * - Page initialization after HTMX navigation
 * - Theme and sidebar state management
 * - Toast notifications
 * - Global utilities
 */

// Log immediately to confirm script is loading
console.debug('TIDE app.js loading...');

(function() {
    'use strict';

    const NAV_GROUP_IDS = [
        'nav-group-systems',
        'nav-group-rules',
        'nav-group-libraries',
        'nav-group-threats',
        'nav-group-mitre',
        'nav-group-account'
    ];

    // ========================================
    // CONFIGURATION
    // ========================================
    
    const TIDE = {
        initialized: false,
        currentPage: null
    };

    // ========================================
    // HELPER FUNCTIONS (internal)
    // ========================================

    /**
     * Update theme toggle UI: the account group's item names the theme it switches to.
     */
    function updateThemeUI(isLight) {
        const label = document.getElementById('theme-label');
        if (label) {
            label.textContent = isLight ? 'Dark mode' : 'Light mode';
        }
        // Profile & Preferences' Dark / Light buttons, when that page is open.
        const dark = document.getElementById('theme-dark');
        const light = document.getElementById('theme-light');
        if (dark) dark.classList.toggle('active', !isLight);
        if (light) light.classList.toggle('active', isLight);
    }

    // ========================================
    // GLOBAL FUNCTIONS (exposed for inline onclick handlers)
    // These must be defined immediately, NOT inside DOMContentLoaded
    // ========================================

    /**
     * Toggle sidebar expanded/collapsed state
     */
    window.toggleSidebar = function() {
        const sidebar = document.getElementById('sidebar');
        const toggle = document.getElementById('sidebar-toggle');
        
        if (!sidebar || !toggle) {
            console.error('toggleSidebar: sidebar or toggle element not found');
            return;
        }
        
        const toggleIcon = toggle.querySelector('.toggle-icon');
        const toggleLabel = toggle.querySelector('.nav-label');
        const isExpanded = sidebar.classList.toggle('expanded');
        
        // Update toggle icon and tooltip
        if (isExpanded) {
            if (toggleIcon) toggleIcon.innerHTML = '<path d="m15 18-6-6 6-6"/>';
            if (toggleLabel) toggleLabel.textContent = 'Collapse';
            toggle.setAttribute('data-tooltip', 'Collapse');
        } else {
            if (toggleIcon) toggleIcon.innerHTML = '<path d="m9 18 6-6-6-6"/>';
            if (toggleLabel) toggleLabel.textContent = 'Expand';
            toggle.setAttribute('data-tooltip', 'Expand');
        }
        
        // Save preference
        localStorage.setItem('sidebar-expanded', isExpanded);
    };

    /**
     * Toggle a sidebar nav group, remembered as every fold is (data-fold in the sidebar's
     * data-fold-store). Opening one closes the rest.
     */
    window.toggleNavGroup = function(id) {
        const el = document.getElementById(id);
        if (!el) return;

        if (el.classList.contains('collapsed')) {
            NAV_GROUP_IDS.forEach(function(groupId) {
                const groupEl = document.getElementById(groupId);
                if (!groupEl || groupId === id) return;
                groupEl.classList.add('collapsed');
                saveFold(groupEl, false);
            });
        }
        saveFold(el, !el.classList.toggle('collapsed'));
    };

    /**
     * Toggle client switcher dropdown
     */
    window.toggleClientMenu = function(event) {
        if (event) {
            event.stopPropagation();
            event.preventDefault();
        }
        var switcher = document.getElementById('client-switcher');
        if (!switcher) return;
        var isOpen = switcher.classList.contains('open');
        if (isOpen) {
            switcher.classList.remove('open');
            document.removeEventListener('click', closeClientMenu);
        } else {
            switcher.classList.add('open');
            setTimeout(function() {
                document.addEventListener('click', closeClientMenu);
            }, 10);
        }
    };

    function closeClientMenu(e) {
        var switcher = document.getElementById('client-switcher');
        if (switcher && !switcher.contains(e.target)) {
            switcher.classList.remove('open');
            document.removeEventListener('click', closeClientMenu);
        }
    }

    /**
     * Toggle theme between light and dark
     */
    window.setTheme = function(isLight) {
        if (!document.body) return;
        document.body.classList.toggle('light', isLight);
        localStorage.setItem('theme', isLight ? 'light' : 'dark');
        updateThemeUI(isLight);
    };

    /**
     * Brand colour: a hue (0-360) replaces the accent colour (body.brand-custom in style.css);
     * null goes back to the theme's own. ``restoring`` applies a saved hue without saving it again.
     */
    window.setBrandHue = function(hue, restoring) {
        if (!document.body) return;
        const custom = hue !== null && hue !== undefined && hue !== '';
        if (custom) document.documentElement.style.setProperty('--brand-hue', hue);
        else document.documentElement.style.removeProperty('--brand-hue');
        document.body.classList.toggle('brand-custom', custom);
        if (restoring) return;
        if (custom) localStorage.setItem('brand-hue', hue);
        else localStorage.removeItem('brand-hue');
    };

    window.toggleTheme = function() {
        window.setTheme(!document.body.classList.contains('light'));
    };

    /**
     * Show a toast notification
     */
    window.showToast = function(message, type, duration) {
        type = type || 'success';
        const container = document.getElementById('toast-container');
        if (!container) return;
        
        const toast = document.createElement('div');
        toast.className = 'toast toast-' + type;
        toast.textContent = message;
        container.appendChild(toast);
        
        // Trigger reflow for animation
        toast.offsetHeight;
        toast.classList.add('show');
        
        setTimeout(function() {
            toast.classList.remove('show');
            setTimeout(function() { toast.remove(); }, 300);
        }, duration || 3000);
    };

    function slidePanelWidthKey() {
        var userId = (document.body && document.body.dataset.userId) || 'anonymous';
        return 'tide.slidePanel.width.' + userId;
    }

    function clampSlidePanelWidth(width) {
        var min = Math.min(360, window.innerWidth);
        var max = Math.max(min, Math.floor(window.innerWidth * 0.9));
        return Math.max(min, Math.min(max, Math.round(width)));
    }

    window.initTechniqueSlidePanel = function(root) {
        root = root || document;
        var panel = root.querySelector ? root.querySelector('.slide-panel') : null;
        if (!panel || panel.dataset.resizableReady === 'true') return;
        panel.dataset.resizableReady = 'true';

        if (window.innerWidth > 980) {
            var stored = parseInt(localStorage.getItem(slidePanelWidthKey()) || '', 10);
            if (stored) panel.style.setProperty('--slide-panel-width', clampSlidePanelWidth(stored) + 'px');
        }

        var handle = panel.querySelector('[data-slide-panel-resize]');
        if (!handle) return;
        handle.addEventListener('pointerdown', function(event) {
            if (window.innerWidth <= 980) return;
            event.preventDefault();
            event.stopPropagation();
            handle.setPointerCapture(event.pointerId);
            panel.classList.add('is-resizing');
            document.body.classList.add('is-resizing-slide-panel');

            function onMove(moveEvent) {
                var width = clampSlidePanelWidth(window.innerWidth - moveEvent.clientX);
                panel.style.setProperty('--slide-panel-width', width + 'px');
            }

            function onUp(upEvent) {
                handle.releasePointerCapture(upEvent.pointerId);
                panel.classList.remove('is-resizing');
                document.body.classList.remove('is-resizing-slide-panel');
                localStorage.setItem(slidePanelWidthKey(), Math.round(panel.getBoundingClientRect().width));
                handle.removeEventListener('pointermove', onMove);
                handle.removeEventListener('pointerup', onUp);
                handle.removeEventListener('pointercancel', onUp);
            }

            handle.addEventListener('pointermove', onMove);
            handle.addEventListener('pointerup', onUp);
            handle.addEventListener('pointercancel', onUp);
        });
    };

    // Expose TIDE namespace for debugging
    window.TIDE = TIDE;

    // What a script says when its request never reached TIDE (a lost connection, TIDE restarting).
    TIDE.UNREACHABLE = 'TIDE could not be reached, so nothing was changed. Check your connection and try again.';

    // Why a request failed, as one sentence (#117). TIDE's own failures carry it, ending with their
    // error code: a JSON body's "message", or the [data-tide-error] alert in an HTML one. Anything
    // else says its HTTP status. header(name) reads a response header (an xhr's or a fetch's).
    TIDE.failureText = function (status, header, body) {
        var text = String(body || '').trim(), said = '';
        if (text.charAt(0) === '{') {
            try { said = JSON.parse(text).message || ''; } catch (_) { said = ''; }
        } else if (text.indexOf('data-tide-error') !== -1) {
            var box = new DOMParser().parseFromString(text, 'text/html').querySelector('[data-tide-error]');
            said = box ? box.textContent.trim() : '';
        }
        if (said) return said;
        var code = header ? header('X-TIDE-Error-Code') : '';
        return 'Could not complete that (HTTP ' + status + (code ? ', ' + code : '') + '). Try again, or refresh the page.';
    };
    // The same for a fetch() that failed: reads its body, so call it once, in place of r.json().
    TIDE.fetchFailure = function (r) {
        return r.text().then(function (body) {
            return TIDE.failureText(r.status, function (h) { return r.headers.get(h); }, body);
        }, function () { return TIDE.failureText(r.status, null, ''); });
    };

    // An icon for markup a script builds: the same SVG as the templates' icon macro, from the
    // <template id="tide-icons"> in base.html. TIDE.icon gives the element, TIDE.iconHtml its markup.
    TIDE.icon = function (name, size) {
        var defs = document.getElementById('tide-icons');
        var src = defs && defs.content.querySelector('[data-icon="' + name + '"] svg');
        if (!src) return null;
        var svg = src.cloneNode(true);
        if (size) { svg.setAttribute('width', size); svg.setAttribute('height', size); }
        return svg;
    };
    TIDE.iconHtml = function (name, size) {
        var svg = TIDE.icon(name, size);
        return svg ? svg.outerHTML : '';
    };
    // A vendor script, loaded once; chain the promises to load several in order. On hx-boost
    // navigation head-support runs a page's <head> scripts in whatever order they arrive, so a
    // script that needs another (CodeMirror's YAML mode) is loaded with this, not in <head>.
    var scriptsLoading = {};
    TIDE.loadScript = function (src) {
        if (!scriptsLoading[src]) {
            scriptsLoading[src] = new Promise(function (resolve, reject) {
                var s = document.createElement('script');
                s.src = src;
                s.onload = resolve;
                s.onerror = function () { delete scriptsLoading[src]; reject(new Error('Failed to load ' + src)); };
                document.head.appendChild(s);
            });
        }
        return scriptsLoading[src];
    };
    // CodeMirror with its YAML mode, for the YAML editors (Sigma's own rule, Management's Sigma assets).
    TIDE.codeMirrorYaml = function () {
        var core = typeof CodeMirror !== 'undefined' ? Promise.resolve()
            : TIDE.loadScript('/static/js/vendor/codemirror.min.js');
        return core.then(function () {
            return CodeMirror.modes && CodeMirror.modes.yaml ? null
                : TIDE.loadScript('/static/js/vendor/codemirror-yaml.min.js');
        }).then(function () { return CodeMirror; });
    };

    // Search boxes: what the words typed mean, read as the server reads them (app/services/search_query.py):
    // every word, "a phrase", NOT word or !word, AND, OR and (brackets); operators only in capitals.
    // TIDE.searchMatcher(text) gives a test taking a string or a list of them (each word may be in any
    // of them), or null when there is nothing to search for; its .words are the words searched for.
    function searchTokens(text) {
        var out = [], i = 0, n = text.length, depth = 0, ch, j, end, word;
        while (i < n) {
            ch = text[i];
            if (/\s/.test(ch)) {
                i++;
            } else if (ch === '"') {
                end = text.indexOf('"', i + 1);
                if (end < 0) end = n;
                if (text.slice(i + 1, end).trim()) out.push({ kind: 'word', value: text.slice(i + 1, end).toLowerCase() });
                i = end + 1;
            } else if (ch === '!') {
                out.push({ kind: 'op', value: 'NOT' }); i++;
            } else if (ch === '(') {
                out.push({ kind: '(' }); depth++; i++;
            } else if (ch === ')' && depth) {
                out.push({ kind: ')' }); depth--; i++;
            } else {
                for (j = i; j < n && !/\s/.test(text[j]) && text[j] !== '"' && !(text[j] === ')' && depth); j++) {}
                word = text.slice(i, j);
                out.push(word === 'AND' || word === 'OR' || word === 'NOT' ? { kind: 'op', value: word }
                    : { kind: 'word', value: word.toLowerCase() });
                i = j;
            }
        }
        return out;
    }
    TIDE.searchMatcher = function (text) {
        var tokens = searchTokens(String(text || '').trim()), at = 0;
        function peek() { return tokens[at]; }
        function isOp(tok, value) { return !!tok && tok.kind === 'op' && tok.value === value; }
        function joined(kind, parts) {
            parts = parts.filter(Boolean);
            return !parts.length ? null : parts.length === 1 ? parts[0] : { kind: kind, parts: parts };
        }
        function anyOf() {
            var parts = [allOf()];
            while (isOp(peek(), 'OR')) { at++; parts.push(allOf()); }
            return joined('or', parts);
        }
        function allOf() {
            var parts = [], tok;
            while ((tok = peek()) && tok.kind !== ')' && !isOp(tok, 'OR')) {
                if (isOp(tok, 'AND')) at++; else parts.push(one());
            }
            return joined('and', parts);
        }
        function one() {
            var tok = tokens[at++], next, inner;
            if (tok.kind === 'op') {   // NOT: AND and OR never get here
                next = peek();
                if (!next || next.kind === ')' || isOp(next, 'AND') || isOp(next, 'OR')) return null;
                inner = one();
                return inner ? { kind: 'not', node: inner } : null;
            }
            if (tok.kind === '(') {
                inner = anyOf();
                if (peek() && peek().kind === ')') at++;
                return inner;
            }
            return { kind: 'word', value: tok.value };
        }
        var parts = [];
        while (peek()) {
            parts.push(anyOf());
            if (peek()) at++;   // a ")" with no group open: skip it
        }
        var tree = joined('and', parts);
        if (!tree) return null;
        function test(node, hay) {
            if (node.kind === 'word') return hay.indexOf(node.value) !== -1;
            if (node.kind === 'not') return !test(node.node, hay);
            return node.kind === 'and' ? node.parts.every(function (p) { return test(p, hay); })
                : node.parts.some(function (p) { return test(p, hay); });
        }
        function words(node) {
            if (node.kind === 'word') return [node.value];
            if (node.kind === 'not') return [];
            return node.parts.reduce(function (all, p) { return all.concat(words(p)); }, []);
        }
        var matches = function (fields) {
            var list = Array.isArray(fields) ? fields : [fields];
            return test(tree, list.filter(function (f) { return f != null; }).join('\n').toLowerCase());
        };
        matches.words = words(tree);
        return matches;
    };

    // The inline loading state (loading_state(label, inline=true) in components/ui/loading_state.html).
    TIDE.loadingHtml = function (label) {
        var svg = TIDE.icon('loader', 14);
        if (svg) svg.classList.add('spin');
        var span = document.createElement('span');
        span.className = 'loading-state__label';
        span.textContent = label || 'Loading…';
        return '<div class="loading-state loading-state--inline" role="status" aria-live="polite">' +
            (svg ? svg.outerHTML : '') + span.outerHTML + '</div>';
    };

    /**
     * Choice dropdowns: every choice in TIDE is a button naming what is chosen, opening a panel of
     * rows. Filter bars render them (macros/filters.html); any other <select> (a form's, a
     * dialog's, a window's) is turned into the same by tideEnhanceSelect below. Either way the
     * <select> stays, hidden, holding the value: forms, hx-include and page scripts read and set it
     * as before, and the rows follow it (its options, value and disabled state).
     * One panel is open at a time: opening one closes the others, and a click outside or Escape
     * closes it. A panel that would overflow the viewport's right edge is anchored to the right.
     * One in a dialog or side panel that would run past the box it scrolls in floats over it
     * instead (floatDropdown).
     */
    function closeFilterDropdowns(except) {
        document.querySelectorAll('.tide-filter-dropdown').forEach(function (d) {
            if (d === except || d.style.display === 'none') return;
            d.style.display = 'none';
            sinkDropdown(d);
            var btn = document.querySelector('[data-target="' + d.id + '"]');
            if (btn) btn.setAttribute('aria-expanded', 'false');
        });
    }
    window.tideToggleFilterDropdown = function(id) {
        var dd = document.getElementById(id);
        if (!dd) return;
        var opening = dd.style.display === 'none' || !dd.style.display;
        closeFilterDropdowns(dd);
        if (opening) window.tideFilterSync(dd.parentElement);
        // In a dialog, a side panel, or a page section that scrolls inside itself (.sys-fill).
        var box = opening && dd.closest('.modal-content, .slide-panel, .sys-fill') && scrollBox(dd), tall = box && box.scrollHeight;
        dd.style.display = opening ? 'block' : 'none';
        var btn = document.querySelector('[data-target="' + id + '"]');
        if (btn) btn.setAttribute('aria-expanded', opening ? 'true' : 'false');
        sinkDropdown(dd);
        if (opening) {
            var rect = dd.getBoundingClientRect(), clip = clipBox(dd);
            if (rect.right > Math.min(window.innerWidth, clip ? clip.getBoundingClientRect().right : Infinity)) {
                dd.style.left = 'auto';
                dd.style.right = '0';
            }
            if (box && btn && box.scrollHeight > tall) floatDropdown(dd, btn);
        }
    };

    // The box that would cut a panel off at its right: its nearest ancestor that clips sideways (a
    // rule library's browser), if any.
    function clipBox(el) {
        for (var p = el.parentElement; p && p !== document.body; p = p.parentElement) {
            var ox = getComputedStyle(p).overflowX;
            if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return p;
        }
        return null;
    }

    // The box a panel scrolls with: its nearest ancestor that scrolls or clips (a dialog's body, a
    // system page section's body), if any.
    function scrollBox(el) {
        for (var p = el.parentElement; p && p !== document.body; p = p.parentElement) {
            var oy = getComputedStyle(p).overflowY;
            if (oy === 'auto' || oy === 'scroll' || oy === 'hidden') return p;
        }
        return null;
    }
    // A panel that runs past that box makes it scroll as well as itself (a long list in a dialog),
    // or is cut off. It is shown over the box instead, fixed to the viewport by its button, as wide
    // as it was: below the button, or above when there's more room there, and no taller than fits.
    function floatDropdown(dd, btn) {
        var rect = dd.getBoundingClientRect();
        var b = btn.getBoundingClientRect(), gap = 4, margin = 8;
        var below = window.innerHeight - b.bottom - gap - margin, above = b.top - gap - margin;
        dd.classList.add('tide-filter-dropdown--float');
        dd.style.width = dd.style.minWidth = rect.width + 'px';
        dd.style.left = Math.max(margin, Math.min(rect.left, window.innerWidth - rect.width - margin)) + 'px';
        dd.style.right = 'auto';
        if (below >= rect.height || below >= above) {
            dd.style.top = b.bottom + 'px';
            dd.style.maxHeight = Math.min(rect.height, below) + 'px';
        } else {
            dd.style.top = 'auto';
            dd.style.bottom = (window.innerHeight - b.top + gap) + 'px';
            dd.style.maxHeight = Math.min(rect.height, above) + 'px';
        }
    }
    function sinkDropdown(dd) {
        dd.classList.remove('tide-filter-dropdown--float');
        ['left', 'right', 'top', 'bottom', 'width', 'minWidth', 'maxHeight'].forEach(function (k) { dd.style[k] = ''; });
    }
    // A floating panel stays by its button only while nothing moves: a scroll outside it, or a resize,
    // closes it, as a browser's own dropdown does.
    function closeFloating(e) {
        var open = document.querySelector('.tide-filter-dropdown--float');
        if (open && open.style.display !== 'none' && !(e.target && e.target.nodeType === 1 && open.contains(e.target))) {
            closeFilterDropdowns();
        }
    }
    document.addEventListener('scroll', closeFloating, true);
    window.addEventListener('resize', closeFloating);
    // Capture phase: a dialog keeps its clicks to itself (data-stop-click), and a dropdown in it
    // must still close.
    document.addEventListener('click', function (e) {
        var inside = null;
        document.querySelectorAll('.tide-filter-dropdown').forEach(function (d) {
            if (d.parentElement.contains(e.target)) inside = d;
        });
        closeFilterDropdowns(inside);
    }, true);
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') closeFilterDropdowns();
    });

    // A choice group ([data-filter-choices]): its <select>, its panel, and the box its rows sit in
    // (the group itself in a filter bar's panel; the panel beside an enhanced select).
    function choiceParts(group) {
        var select = group.querySelector('select[data-filter-choice]');
        var outer = group.closest('.tide-filter-dropdown');
        var dd = outer || group.querySelector('.tide-filter-dropdown');
        return { select: select, dd: dd, box: outer ? group : dd };
    }
    function selectOf(dd) {
        return dd.querySelector('select[data-filter-choice]') || dd.parentElement.querySelector(':scope > select[data-filter-choice]');
    }

    // The button names what is chosen: the chosen option(s), a multi's ticked rows, or a range's two
    // ends (its data-all-text when none is). A panel with no data-filter-kind is named by its page.
    function filterLabel(dd) {
        var kind = dd && dd.getAttribute('data-filter-kind'), label = dd && document.getElementById(dd.id.replace(/-dropdown$/, '-label'));
        if (!label || !kind) return;
        var texts;
        if (kind === 'choice') {
            var select = selectOf(dd);
            if (!select) return;
            texts = Array.prototype.map.call(select.selectedOptions, function (o) { return o.textContent.trim(); }).filter(Boolean);
            if (!texts.length && !select.multiple) texts = ['—'];
        } else if (kind === 'range') {
            var ends = dd.querySelectorAll('.tide-filter-range input'), from = ends[0] ? ends[0].value : '', to = ends[1] ? ends[1].value : '';
            texts = from || to ? [(from || '…') + ' – ' + (to || '…')] : [];
        } else {
            texts = Array.prototype.map.call(dd.querySelectorAll('input[type=checkbox]:checked'), function (i) {
                return i.nextElementSibling ? i.nextElementSibling.textContent.trim() : i.value;
            });
        }
        label.textContent = texts.length ? texts.join(', ') : (dd.getAttribute('data-all-text') || '');
    }

    // Rows for a select's options (and its option groups, as section labels): radios for one
    // choice, tick boxes for a multiple select.
    function buildRows(box, select) {
        box.querySelectorAll(':scope > label.rh-checkbox-row, :scope > .tide-filter-section-label[data-optgroup]').forEach(function (n) { n.remove(); });
        function add(o) {
            var row = document.createElement('label'), pick = document.createElement('input'), text = document.createElement('span');
            row.className = 'rh-checkbox-row' + (o.disabled ? ' is-disabled' : '');
            pick.type = select.multiple ? 'checkbox' : 'radio';
            pick.value = o.value;
            pick.disabled = o.disabled;
            pick.setAttribute('data-filter-pick', '');
            text.textContent = o.textContent;
            row.appendChild(pick);
            row.appendChild(text);
            box.appendChild(row);
        }
        Array.prototype.forEach.call(select.children, function (node) {
            if (node.tagName === 'OPTGROUP') {
                var head = document.createElement('div');
                head.className = 'tide-filter-section-label';
                head.setAttribute('data-optgroup', '');
                head.textContent = node.label;
                box.appendChild(head);
                Array.prototype.forEach.call(node.children, add);
            } else if (node.tagName === 'OPTION') {
                add(node);
            }
        });
    }
    function syncGroup(group) {
        var parts = choiceParts(group), select = parts.select;
        if (!select || !parts.box) return;
        var picks = parts.box.querySelectorAll(':scope > label > input[data-filter-pick]');
        var same = picks.length === select.options.length && Array.prototype.every.call(picks, function (r, i) {
            return r.value === select.options[i].value && r.disabled === select.options[i].disabled
                && r.nextElementSibling && r.nextElementSibling.textContent === select.options[i].textContent;
        });
        if (!same) buildRows(parts.box, select);
        parts.box.querySelectorAll(':scope > label > input[data-filter-pick]').forEach(function (r, i) {
            r.checked = select.multiple ? !!(select.options[i] && select.options[i].selected) : r.value === select.value;
        });
        if (group.classList.contains('tide-select')) {        // an enhanced select: its button follows it
            var btn = group.querySelector(':scope > .tide-filter-btn');
            if (btn) btn.disabled = select.disabled;
            group.hidden = select.hidden;
            group.style.display = select.style.display === 'none' ? 'none' : '';
        }
        filterLabel(parts.dd);
    }
    window.tideFilterSync = function (root) {
        root = root || document;
        var groups = Array.prototype.slice.call(root.querySelectorAll('[data-filter-choices]'));
        if (root.matches && root.matches('[data-filter-choices]')) groups.unshift(root);
        groups.forEach(syncGroup);
        root.querySelectorAll('.tide-filter-dropdown[data-filter-kind="multi"], .tide-filter-dropdown[data-filter-kind="range"]').forEach(filterLabel);
    };
    function syncSoon(group) {
        if (!group || group.__tideSyncQueued) return;
        group.__tideSyncQueued = true;
        Promise.resolve().then(function () { group.__tideSyncQueued = false; syncGroup(group); });
    }
    // Picking a row: it becomes the select's value, whose input and change go on as before (the
    // row's own change stops here). A one-choice dropdown then closes.
    document.addEventListener('change', function (e) {
        var t = e.target;
        if (t.matches && t.matches('input[data-filter-pick]')) {
            e.stopPropagation();
            var group = t.closest('[data-filter-choices]'), parts = choiceParts(group), select = parts.select;
            if (select.multiple) {
                Array.prototype.forEach.call(select.options, function (o) { if (o.value === t.value) o.selected = t.checked; });
            } else {
                group.querySelectorAll('input[data-filter-pick]').forEach(function (r) { r.checked = r === t; });
                select.value = t.value;
            }
            filterLabel(parts.dd);
            if (!select.multiple && parts.dd && parts.dd.getAttribute('data-filter-kind') === 'choice') closeFilterDropdowns();
            // input too: a rule library's browser refreshes on input
            select.dispatchEvent(new Event('input', { bubbles: true }));
            select.dispatchEvent(new Event('change', { bubbles: true }));
        } else if (t.matches && t.matches('.tide-filter-dropdown[data-filter-kind="multi"] input[type=checkbox], '
                                          + '.tide-filter-dropdown[data-filter-kind="range"] input')) {
            filterLabel(t.closest('.tide-filter-dropdown'));
        }
    }, true);
    document.addEventListener('htmx:beforeRequest', function () { window.tideFilterSync(); });
    document.addEventListener('reset', function (e) { setTimeout(function () { window.tideFilterSync(e.target); }, 0); }, true);
    // A Filters fold (macros/filters.html more_filters) says how many of its filters are set: a box
    // ticked, a range filled, or a choice other than its default (data-filter-default, else none).
    // A choice that only orders or groups the list (data-filter-order) doesn't count.
    document.addEventListener('change', function (e) {
        var more = e.target.closest && e.target.closest('.filters-more');
        if (!more) return;
        var n = 0;
        more.querySelectorAll('[data-filter]').forEach(function (f) {
            var fields = f.querySelectorAll('select[data-filter-choice]:not([data-filter-order]), input[type=number], input[type=date]');
            if (f.querySelector('input[type=checkbox]:checked') || Array.prototype.some.call(fields, function (el) {
                return el.value !== (el.getAttribute('data-filter-default') || '');
            })) n++;
        });
        var count = more.querySelector('[data-filters-count]');
        if (count) { count.textContent = n; count.hidden = !n; }
    });

    // A filter bar's counts once its filters change: the server's "filterCounts" event (HX-Trigger),
    // {field name: {choice: n}}, puts each number beside its choice. The bar itself isn't redrawn.
    // A rule library's browser has too many choices for a header: its list carries them instead
    // (<script type="application/json" data-filter-counts>), read once the list is swapped in.
    document.addEventListener('filterCounts', function (e) {
        var counts = e.detail || {};
        Object.keys(counts).forEach(function (name) {
            var of = counts[name];
            if (!of || typeof of !== 'object' || of.nodeType) return;
            document.querySelectorAll('.filters-bar [name="' + name + '"], .browser-filters [name="' + name + '"]').forEach(function (field) {
                var group = field.matches('select[data-filter-choice]') && field.closest('[data-filter-choices]');
                var picks = group ? group.querySelectorAll('input[data-filter-pick]') : field.type === 'checkbox' ? [field] : [];
                Array.prototype.forEach.call(picks, function (input) {
                    var n = input.parentElement.querySelector('.rh-checkbox-count');
                    if (n) n.textContent = of[input.value] || 0;
                });
            });
        });
        hideEmptyChoices();
    });
    // A rule library's browser leaves out the choices that would show no rules (some of its filters
    // have over a hundred), but never one that is ticked.
    function hideEmptyChoices() {
        document.querySelectorAll('.browser-filters .tide-filter-dropdown label.rh-checkbox-row').forEach(function (row) {
            var n = row.querySelector('.rh-checkbox-count'), box = row.querySelector('input[type=checkbox]');
            if (n && box) row.classList.toggle('is-empty-choice', n.textContent.trim() === '0' && !box.checked);
        });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', hideEmptyChoices);
    else hideEmptyChoices();
    document.addEventListener('htmx:afterSwap', function (e) {
        var t = e.detail && e.detail.target, held = t && t.querySelector && t.querySelector('script[data-filter-counts]');
        if (!held) return;
        try {
            document.dispatchEvent(new CustomEvent('filterCounts', { detail: JSON.parse(held.textContent) }));
        } catch (err) { /* not JSON: the counts stay as they were */ }
    });

    // A list whose filters are kept in the address ([data-keep-url], the page's path): after a request
    // to its own hx-get fills it, the address takes that request's query, so a refresh, or a reload
    // after an action, shows the same.
    document.addEventListener('htmx:afterRequest', function (e) {
        var t = e.detail && e.detail.target, page = t && t.getAttribute && t.getAttribute('data-keep-url');
        var path = (e.detail.pathInfo && (e.detail.pathInfo.finalRequestPath || e.detail.pathInfo.requestPath)) || '';
        if (!e.detail.successful || !page || path.split('?')[0] !== t.getAttribute('hx-get')) return;
        window.history.replaceState(null, '', page + (path.indexOf('?') >= 0 ? path.slice(path.indexOf('?')) : ''));
    });

    // A select follows itself: its options or state changing (a script filling it, disabling or
    // hiding it), or a script setting its value, redraws its rows and button.
    var VALUE = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
    var INDEX = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'selectedIndex');
    function watchSelect(select) {
        if (select.__tideWatched) return;
        select.__tideWatched = true;
        var group = select.closest('[data-filter-choices]');
        new MutationObserver(function () { syncSoon(group); }).observe(select, {
            childList: true, subtree: true, characterData: true, attributes: true,
            attributeFilter: ['disabled', 'hidden', 'style', 'selected', 'label'],
        });
        Object.defineProperty(select, 'value', {
            configurable: true,
            get: function () { return VALUE.get.call(this); },
            set: function (v) { VALUE.set.call(this, v); syncSoon(group); },
        });
        Object.defineProperty(select, 'selectedIndex', {
            configurable: true,
            get: function () { return INDEX.get.call(this); },
            set: function (v) { INDEX.set.call(this, v); syncSoon(group); },
        });
    }

    // A label for an enhanced select (still its label, for scripts and validation messages) moves
    // focus to its button.
    document.addEventListener('click', function (e) {
        var label = e.target.closest && e.target.closest('label[for]');
        var select = label && document.getElementById(label.htmlFor);
        if (!select || !select.classList.contains('tide-select__native')) return;
        e.preventDefault();
        var btn = select.parentElement.querySelector(':scope > .tide-filter-btn');
        if (btn) btn.focus();
    });

    // A form that won't send because a field is missing or wrong must show that field: open every
    // folded section (<details>) holding one, and for a TIDE dropdown put focus on its button, as
    // the select itself is hidden. Otherwise Save seems to do nothing.
    document.addEventListener('invalid', function (e) {
        var field = e.target;
        for (var d = field.closest && field.closest('details:not([open])'); d; d = d.parentElement && d.parentElement.closest('details:not([open])')) d.open = true;
        if (!field.classList || !field.classList.contains('tide-select__native')) return;
        setTimeout(function () {
            var btn = field.parentElement.querySelector(':scope > .tide-filter-btn');
            if (btn && document.activeElement === field) btn.focus();
        }, 0);
    }, true);

    // Any other <select> becomes the same control: the select, still in its form, beside a button
    // and a panel of rows. Its layout classes (a width, a margin) move to the wrapper. A select marked
    // data-native is left as it is.
    var enhanced = 0;
    var CHEVRON = '<svg class="icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>';
    var LOOKS = ['form-input', 'form-select', 'rule-form-select'];
    window.tideEnhanceSelect = function (select) {
        if (select.hasAttribute('data-filter-choice')) { watchSelect(select); syncSoon(select.closest('[data-filter-choices]')); return; }
        if (select.hasAttribute('data-native') || !select.parentNode) return;
        var id = 'ts-' + (++enhanced);
        var wrap = document.createElement('div');
        var keep = Array.prototype.filter.call(select.classList, function (c) {
            return LOOKS.indexOf(c) === -1 && c !== 'tide-select__native';
        });
        var block = LOOKS.some(function (c) { return select.classList.contains(c); });
        wrap.className = ['tide-select', block ? 'tide-select--block' : ''].concat(keep).join(' ').trim();
        wrap.setAttribute('data-filter-choices', '');
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.id = id + '-btn';
        btn.className = 'btn btn-secondary form-input form-select tide-filter-btn';
        btn.setAttribute('data-click', 'filterDropdown.toggle');
        btn.setAttribute('data-target', id + '-dropdown');
        btn.setAttribute('aria-expanded', 'false');
        btn.setAttribute('aria-haspopup', 'listbox');
        if (select.getAttribute('aria-label')) btn.setAttribute('aria-label', select.getAttribute('aria-label'));
        if (select.title) btn.title = select.title;
        if (select.name) btn.setAttribute('name', select.name);
        btn.innerHTML = '<span class="tide-filter-label" id="' + id + '-label"></span>' + CHEVRON;
        var dd = document.createElement('div');
        dd.id = id + '-dropdown';
        dd.className = 'tide-filter-dropdown';
        dd.style.display = 'none';
        dd.setAttribute('data-filter-kind', 'choice');
        if (select.multiple) dd.setAttribute('data-all-text', select.getAttribute('data-placeholder') || 'None');
        select.parentNode.insertBefore(wrap, select);
        wrap.appendChild(select);
        wrap.appendChild(btn);
        wrap.appendChild(dd);
        select.setAttribute('data-filter-choice', '');
        select.classList.add('tide-select__native');
        select.tabIndex = -1;
        watchSelect(select);
        syncGroup(wrap);
    };

    // A swap keeps an element with an id by giving the new one the old one's attributes until the swap
    // settles (htmx's attribute settling): a select redrawn in place is enhanced while it wears the old,
    // enhanced attributes, then gets its own back and shows beside its button. Once settled, make each
    // select in the swap enhanced again, its button the only one seen.
    document.addEventListener('htmx:afterSettle', function (e) {
        var root = (e.detail && e.detail.target) || document;
        if (!root.querySelectorAll) return;
        root.querySelectorAll('select:not([data-native])').forEach(function (select) {
            var wrap = select.parentElement;
            if (wrap && wrap.classList.contains('tide-select')) {
                wrap.classList.remove('tide-select__native');
                if (select.classList.contains('tide-select__native')) return;
                select.classList.add('tide-select__native');
                select.setAttribute('data-filter-choice', '');
                select.tabIndex = -1;
                syncGroup(wrap);
            } else if (!select.hasAttribute('data-filter-choice')) {
                window.tideEnhanceSelect(select);
            }
        });
    });

    window.tideInitInfiniteScroll = function(root) {
        var scope = root && root.querySelectorAll ? root : document;
        var sentinels = Array.prototype.slice.call(
            scope.querySelectorAll('.infinite-scroll-sentinel:not([data-observed])')
        );
        if (scope.matches && scope.matches('.infinite-scroll-sentinel:not([data-observed])')) {
            sentinels.unshift(scope);
        }
        sentinels.forEach(function(sentinel) {
            sentinel.dataset.observed = 'true';
            var scrollRegion = sentinel.closest('.rule-scroll-region');
            // Watch the region only when it actually scrolls. A region that grows with its content
            // (narrow screens) always "contains" the sentinel, which loaded every page in a row.
            var usesInnerScroll = scrollRegion && getComputedStyle(scrollRegion).overflowY !== 'visible'
                && scrollRegion.scrollHeight > scrollRegion.clientHeight + 1;
            var observer = new IntersectionObserver(function(entries) {
                if (!entries.some(function(entry) { return entry.isIntersecting; })) return;
                observer.disconnect();
                htmx.trigger(sentinel, 'tideLoadMore');
            }, {
                root: usesInnerScroll ? scrollRegion : null,
                rootMargin: '0px 0px 600px 0px',
                threshold: 0
            });
            observer.observe(sentinel);
        });
    };

    // ========================================
    // PAGE INITIALIZATION FUNCTIONS
    // ========================================

    /**
     * Restore sidebar expanded/collapsed state from localStorage
     */
    function restoreSidebarState() {
        const sidebar = document.getElementById('sidebar');
        const toggle = document.getElementById('sidebar-toggle');
        
        if (!sidebar || !toggle) return;
        
        const sidebarExpanded = localStorage.getItem('sidebar-expanded') === 'true';
        const toggleIcon = toggle.querySelector('.toggle-icon');
        const toggleLabel = toggle.querySelector('.nav-label');
        
        if (sidebarExpanded) {
            sidebar.classList.add('expanded');
            if (toggleIcon) toggleIcon.innerHTML = '<path d="m15 18-6-6 6-6"/>';
            if (toggleLabel) toggleLabel.textContent = 'Collapse';
            toggle.setAttribute('data-tooltip', 'Collapse');
        } else {
            sidebar.classList.remove('expanded');
            if (toggleIcon) toggleIcon.innerHTML = '<path d="m9 18 6-6-6-6"/>';
            if (toggleLabel) toggleLabel.textContent = 'Expand';
            toggle.setAttribute('data-tooltip', 'Expand');
        }
    }

    /**
     * Restore each nav group's open state (collapsed when none is saved).
     */
    function restoreNavGroupStates() {
        NAV_GROUP_IDS.forEach(function(id) {
            const el = document.getElementById(id);
            if (el) el.classList.toggle('collapsed', savedFold(el) !== true);
        });
    }

    /**
     * Restore theme from localStorage
     */
    function restoreTheme() {
        window.setBrandHue(localStorage.getItem('brand-hue'), true);
        const savedTheme = localStorage.getItem('theme');
        if (savedTheme === 'light') {
            document.body.classList.add('light');
            updateThemeUI(true);
        } else {
            document.body.classList.remove('light');
            updateThemeUI(false);
        }
    }

    /**
     * Update active nav item based on current path
     */
    function updateActiveNavItem() {
        const path = window.location.pathname;
        const navItems = document.querySelectorAll('.sidebar .nav-item[href]');
        
        navItems.forEach(function(item) {
            const href = item.getAttribute('href');
            if (href === path || (href !== '/' && path.startsWith(href))) {
                item.classList.add('active');
            } else {
                item.classList.remove('active');
            }
        });
    }

    /**
     * Initialize page-specific components after navigation
     */
    function initializePage() {
        restoreSidebarState();
        restoreNavGroupStates();
        restoreTheme();
        updateActiveNavItem();
        document.dispatchEvent(new CustomEvent('tide:pageInit'));
    }

    document.addEventListener('change', function(e) {
        var filter = e.target;
        if (!filter || !filter.id) return;
        if (filter.id !== 'history-user-filter' && filter.id !== 'history-action-filter' && filter.id !== 'history-sort-filter') return;

        var historyRoot = filter.closest('.modal-overlay[data-history-modal]');
        if (!historyRoot) return;

        var userFilter = historyRoot.querySelector('#history-user-filter');
        var actionFilter = historyRoot.querySelector('#history-action-filter');
        var sortFilter = historyRoot.querySelector('#history-sort-filter');
        var timelineList = historyRoot.querySelector('#history-timeline-list');

        var userValue = (userFilter && userFilter.value) || '';
        var actionValue = (actionFilter && actionFilter.value) || '';
        var sortValue = (sortFilter && sortFilter.value) || 'desc';
        var containers = [timelineList].filter(Boolean);

        containers.forEach(function(container) {
            var rows = Array.from(container.querySelectorAll('[data-history-row]'));
            rows.forEach(function(row) {
                var matchesUser = !userValue || (row.dataset.user || '') === userValue;
                var matchesAction = !actionValue || (row.dataset.kind || '') === actionValue;
                row.style.display = (matchesUser && matchesAction) ? '' : 'none';
            });

            var sortedRows = rows.slice().sort(function(a, b) {
                var aTime = Date.parse(a.dataset.time || '') || 0;
                var bTime = Date.parse(b.dataset.time || '') || 0;
                return sortValue === 'asc' ? aTime - bTime : bTime - aTime;
            });

            sortedRows.forEach(function(row) {
                container.appendChild(row);
            });
        });
    });

    document.addEventListener('htmx:afterSwap', function(e) {
        var target = e.detail && e.detail.target;
        if (!target || target.id !== 'modal-container') return;

        var historyRoot = target.querySelector('.modal-overlay[data-history-modal]');
        if (!historyRoot) return;

        var sortFilter = historyRoot.querySelector('#history-sort-filter');
        if (sortFilter) {
            sortFilter.dispatchEvent(new Event('change', { bubbles: true }));
        }
    });

    // ══════════════════════════════════════════════════════════════════
    //  Rule modal behaviour (card/table click → modal in #modal-container)
    //   • loading skeleton while the modal/edit request is in flight
    //   • close (X / Esc / backdrop) with focus returned to the opener
    //   • prev / next (buttons + ← →) through the list the modal was opened from
    //   • history toggle, section order and section open/closed remembered per browser
    //   • copy-query button
    // ══════════════════════════════════════════════════════════════════
    var ruleModalOpener = null;      // element that opened the modal (card / row)
    var ruleModalListRoot = null;    // its [data-rule-list] container
    var ruleSkeletonTimer = null;
    var MODAL_PATHS = ['/history-modal', '/edit-form', '/create-form'];

    // Any window built on the rule window's frame (the rule window, the baseline technique window):
    // the overlay carries data-rm-overlay and the dialog data-rule-dom-id -- the id of the card or
    // row that opens it, which is what prev/next walk.
    function ruleModalOverlay() { return document.querySelector('.modal-overlay[data-rm-overlay]'); }

    function closeRuleModal() {
        var overlay = ruleModalOverlay();
        if (!overlay) return false;
        var container = overlay.parentElement;
        overlay.remove();
        if (container && container.id === 'modal-container') container.innerHTML = '';
        if (ruleModalOpener && document.contains(ruleModalOpener)) {
            try { ruleModalOpener.focus({ preventScroll: true }); } catch (_) { /* element not focusable */ }
        }
        return true;
    }

    function showRuleSkeleton(container) {
        var tpl = document.getElementById('rule-modal-skeleton');
        if (!tpl || !container) return;
        container.innerHTML = '';
        container.appendChild(tpl.content.cloneNode(true));
    }

    function clearRuleSkeleton() {
        clearTimeout(ruleSkeletonTimer);
        ruleSkeletonTimer = null;
    }

    // Remember what opened the modal, and show the skeleton if the response is slow.
    document.addEventListener('htmx:beforeRequest', function(e) {
        var elt = e.detail && e.detail.elt;
        var path = (e.detail && e.detail.pathInfo && e.detail.pathInfo.requestPath) || '';
        var target = e.detail && e.detail.target;
        if (elt && elt.hasAttribute && elt.hasAttribute('data-rule-open')) {
            ruleModalOpener = elt;
            ruleModalListRoot = elt.closest('[data-rule-list]');
            // Snapshot the browsable order now, once, from a real card click. Prev/Next below
            // navigates this frozen snapshot by direct AJAX call rather than clicking cards, so
            // it never re-enters this branch and never overwrites the snapshot mid-browse.
            ruleModalNavSnapshot = ruleModalListRoot
                ? snapshotFromItems(Array.prototype.slice.call(ruleModalListRoot.querySelectorAll('[data-rule-open]')))
                : [];
        }
        if (!target || target.id !== 'modal-container') return;
        // A window is already open (prev/next, or a rule opened from inside it): swap the content in
        // place -- no entrance animation and no skeleton, so the window does not flash.
        var open = target.querySelector('.modal-overlay[data-rm-overlay]:not([data-rm-skeleton]) > .modal-content');
        target.classList.toggle('rm-swap-quiet', !!open);
        if (open) { open.setAttribute('aria-busy', 'true'); return; }
        if (!MODAL_PATHS.some(function(p) { return path.indexOf(p) !== -1; })) return;
        clearRuleSkeleton();
        ruleSkeletonTimer = setTimeout(function() { showRuleSkeleton(target); }, 120);
    });
    ['htmx:afterSwap', 'htmx:responseError', 'htmx:sendError', 'htmx:timeout'].forEach(function(name) {
        document.addEventListener(name, function(e) {
            var target = e.detail && e.detail.target;
            if (!target || target.id !== 'modal-container') return;
            clearRuleSkeleton();
            // A failed load only tidies up here: the page's one toast for it says why (initializeApp).
            if (name !== 'htmx:afterSwap') {
                var busy = target.querySelector('.modal-content[aria-busy]');
                if (busy) busy.removeAttribute('aria-busy');
                var overlay = target.querySelector('[data-rm-skeleton]');
                if (overlay) { overlay.remove(); target.innerHTML = ''; }
            }
        });
    });

    // Close handlers (delegated so they work for swapped-in modals). A response can also ask for
    // the window to close once it has updated the page behind it (HX-Trigger-After-Swap).
    document.addEventListener('tideCloseModal', function() { closeRuleModal(); });
    document.addEventListener('click', function(e) {
        if (e.target.closest && e.target.closest('[data-rm-close]')) { closeRuleModal(); return; }
        var overlay = e.target;
        if (overlay && overlay.matches && overlay.matches('.modal-overlay[data-rm-overlay]')) closeRuleModal();
    });

    // Copy (the rule window's query, Rule Monitoring's Markdown): [data-rm-copy] names what to copy;
    // data-copied, if set, is said in a toast. Capture phase, so it works inside a dialog, which keeps
    // its clicks to itself (data-stop-click).
    document.addEventListener('click', function(e) {
        var btn = e.target.closest && e.target.closest('[data-rm-copy]');
        if (!btn) return;
        var src = document.querySelector(btn.getAttribute('data-rm-copy'));
        if (!src || !navigator.clipboard) return;
        // A box that can be changed (Raise issue's Markdown) is copied as it is now.
        navigator.clipboard.writeText(src.tagName === 'TEXTAREA' ? src.value : src.innerText).then(function() {
            btn.classList.add('is-done');
            setTimeout(function() { btn.classList.remove('is-done'); }, 1200);
            if (btn.dataset.copied && typeof showToast === 'function') showToast(btn.dataset.copied, 'success');
        }, function() {
            if (typeof showToast === 'function') showToast('Could not copy: the browser refused access to the clipboard.', 'danger');
        });
    }, true);

    // ── prev / next through the list the modal was opened from ──
    // Walks a snapshot of {id, url} taken when the modal opened, not the live grid: the grid
    // behind the modal can fully reload or re-sort while it's open (recording a search time, a
    // sync, a validation all change the rule's score and trigger refreshRules), which can drop
    // the current rule off the loaded page entirely. Re-deriving "next" from a live query would
    // then find nothing. The snapshot is what the operator was actually browsing; opening an
    // entry from it is a direct AJAX call by URL, not a click on a card that may no longer exist.
    var ruleModalNavSnapshot = [];
    function ruleNavItems() {
        var root = ruleModalListRoot && document.contains(ruleModalListRoot) ? ruleModalListRoot : null;
        if (!root) root = document.querySelector('[data-rule-list]');
        return root ? Array.prototype.slice.call(root.querySelectorAll('[data-rule-open]')) : [];
    }
    // Each rule once, in list order, by the card's id or, where a rule can be listed more than once
    // (Rule Monitoring: under each of its issues), by its data-rule-dom-id.
    function snapshotFromItems(items) {
        var seen = {};
        return items.map(function(el) {
            return { id: el.id || el.getAttribute('data-rule-dom-id'), url: el.getAttribute('hx-get') };
        }).filter(function(entry) {
            if (!entry.id || seen[entry.id]) return false;
            seen[entry.id] = true;
            return true;
        });
    }
    function ruleNavIndex() {
        var modal = document.querySelector('.rule-modal[data-rule-dom-id]');
        if (!modal) return -1;
        // Match on the card's scoped id, not the rule id: the same rule id is on a card per
        // destination once it has been copied, and the first one is not necessarily this one.
        var id = modal.getAttribute('data-rule-dom-id') || ('rule-' + modal.getAttribute('data-rule-id'));
        for (var i = 0; i < ruleModalNavSnapshot.length; i++) if (ruleModalNavSnapshot[i].id === id) return i;
        return -1;
    }
    function ruleNavSentinel() {
        var root = ruleModalListRoot && document.contains(ruleModalListRoot) ? ruleModalListRoot : document.querySelector('[data-rule-list]');
        return root ? root.querySelector('.infinite-scroll-sentinel') : null;
    }
    function updateRuleNavButtons() {
        var modal = document.querySelector('.rule-modal[data-rule-dom-id]');
        if (!modal) return;
        var idx = ruleNavIndex();
        var prev = modal.querySelector('[data-rm-nav="prev"]'), next = modal.querySelector('[data-rm-nav="next"]');
        if (prev) prev.disabled = idx <= 0;
        if (next) next.disabled = idx === -1 || (idx >= ruleModalNavSnapshot.length - 1 && !ruleNavSentinel());
    }
    // Loads a window in place of the open one. The request is marked busy on the open window's
    // prev/next pair: left to htmx, the whole #modal-container is, so every button in it (Validate)
    // swaps its label for its spinner until the next window arrives, and the header jumps.
    function loadIntoWindow(url) {
        var source = document.querySelector('#modal-container .rm-nav') || document.getElementById('modal-container');
        htmx.ajax('GET', url, { source: source, target: '#modal-container', swap: 'innerHTML' });
    }
    function openSnapshotEntry(entry) {
        if (!entry || !entry.url) return;
        var live = entry.id ? (document.getElementById(entry.id) ||
            document.querySelector('[data-rule-open][data-rule-dom-id="' + CSS.escape(entry.id) + '"]')) : null;
        if (live) live.scrollIntoView({ block: 'nearest' });
        loadIntoWindow(entry.url);
    }
    function openAdjacentRule(dir) {
        var idx = ruleNavIndex();
        if (idx === -1) return;
        var nextIdx = idx + (dir === 'next' ? 1 : -1);
        if (nextIdx >= 0 && nextIdx < ruleModalNavSnapshot.length) {
            openSnapshotEntry(ruleModalNavSnapshot[nextIdx]);
            return;
        }
        // At the end of what was snapshotted: pull the next page (infinite scroll) from the
        // live grid, append any newly-loaded entries to the snapshot, then continue.
        var sentinel = dir === 'next' ? ruleNavSentinel() : null;
        if (!sentinel) return;
        var root = ruleModalListRoot;
        var once = function(ev) {
            if (!root || (!root.contains(ev.detail.target) && ev.detail.target !== root && !ev.detail.target.contains(root))) return;
            document.removeEventListener('htmx:afterSettle', once);
            var fresh = snapshotFromItems(ruleNavItems());
            for (var i = ruleModalNavSnapshot.length; i < fresh.length; i++) ruleModalNavSnapshot.push(fresh[i]);
            if (idx + 1 < ruleModalNavSnapshot.length) openSnapshotEntry(ruleModalNavSnapshot[idx + 1]);
        };
        document.addEventListener('htmx:afterSettle', once);
        htmx.trigger(sentinel, 'tideLoadMore');
    }
    // After a Move or Merge the window stays open (#62) on the rule the action leaves you on:
    // ``info`` is the server's X-Tide-Rule-Window, {url, dom_id}. A rule the list wasn't showing (a
    // moved copy has a new destination, so a new card id) takes the place of the rule the action
    // started from, so prev / next carry on from the same spot. A dialog such as Compare may have
    // replaced the window meanwhile, hence the last window shown is remembered.
    var ruleModalLastId = null;
    document.addEventListener('htmx:afterSwap', function(e) {
        var target = e.detail && e.detail.target;
        var modal = target && target.id === 'modal-container' && target.querySelector('.rule-modal[data-rule-dom-id]');
        if (modal) ruleModalLastId = modal.getAttribute('data-rule-dom-id');
    });
    window.tideShowRuleAfterAction = function(info) {
        if (!info || !info.url) return;
        var known = ruleModalNavSnapshot.some(function(entry) { return entry.id === info.dom_id; });
        if (!known && ruleModalLastId) {
            for (var i = 0; i < ruleModalNavSnapshot.length; i++) {
                if (ruleModalNavSnapshot[i].id === ruleModalLastId) {
                    ruleModalNavSnapshot[i] = { id: info.dom_id, url: info.url };
                    break;
                }
            }
        }
        loadIntoWindow(info.url);
    };
    function ruleWindowFrom(response) {
        try { return JSON.parse(response.headers.get('X-Tide-Rule-Window') || 'null'); } catch (_) { return null; }
    }
    window.tideRuleWindowFrom = ruleWindowFrom;
    // A rule-window action sent by htmx (Restore, Give it its own rule id) that leaves the rule under a
    // new id names it in the same header: the window reopens there.
    document.addEventListener('htmx:afterRequest', function(e) {
        var xhr = e.detail && e.detail.xhr;
        if (!xhr || !e.detail.successful) return;
        var info;
        try { info = JSON.parse(xhr.getResponseHeader('X-Tide-Rule-Window') || 'null'); } catch (_) { info = null; }
        if (info) window.tideShowRuleAfterAction(info);
    });

    document.addEventListener('click', function(e) {
        var btn = e.target.closest && e.target.closest('[data-rm-nav]');
        if (btn && !btn.disabled) openAdjacentRule(btn.getAttribute('data-rm-nav'));
    });
    document.addEventListener('keydown', function(e) {
        if (!ruleModalOverlay()) return;
        if (e.key === 'Escape') { closeRuleModal(); return; }
        if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
        if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
        var a = document.activeElement, tag = a && a.tagName;
        if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || (a && a.isContentEditable)) return;
        if (!document.querySelector('.rule-modal[data-rule-dom-id]')) return;   // e.g. edit form is open
        e.preventDefault();
        openAdjacentRule(e.key === 'ArrowRight' ? 'next' : 'prev');
    });

    // ── Preferences remembered per browser: history shown/hidden, section order, section open/closed ──
    window.tideCloseRuleModal = closeRuleModal;      // used by MITRE pills inside the modal (so the side panel is visible)

    function readPref(key, fallback) {
        try { var raw = localStorage.getItem(key); return raw === null ? fallback : JSON.parse(raw); } catch (_) { return fallback; }
    }
    function writePref(key, value) {
        try { localStorage.setItem(key, JSON.stringify(value)); } catch (_) { /* storage blocked */ }
    }

    // ── Window layout (rule window, technique windows, a system's page) ──
    // A layout root ([data-layout-key]: a window's .rule-modal, or a page's wrapper) holds columns
    // (.rm-col[data-col]) of sections ([data-section]). "…" › Sections (components/window_ui.html)
    // shows and hides them, and while its Move sections switch is on every section's handle shows:
    // drag it to any place in any column, or use the arrow keys on it. The arrangement is
    // remembered per kind of root (data-layout-key) as {cols: {left: [...], centre: [...]}, hidden:
    // [...]}. In a window, a column left with nothing visible folds away, and comes back as a drop
    // target while a section is dragged.
    var WINDOW_COL_WIDTHS = { left: 'minmax(260px, 1fr)', centre: 'minmax(0, 1.7fr)', right: 'minmax(240px, 0.85fr)' };
    function layoutRoot(el) { return el.closest('[data-layout-key]'); }
    function windowCols(modal) {
        return Array.prototype.slice.call(modal.querySelectorAll('.rm-col[data-col]')).filter(function(col) { return layoutRoot(col) === modal; });
    }
    function windowSections(col) { return Array.prototype.slice.call(col.querySelectorAll(':scope > [data-section]')); }
    function currentWindowLayout(modal) {
        var cols = {}, hidden = [];
        windowCols(modal).forEach(function(col) {
            cols[col.getAttribute('data-col')] = windowSections(col).map(function(s) {
                if (s.hidden) hidden.push(s.getAttribute('data-section'));
                return s.getAttribute('data-section');
            });
        });
        return { cols: cols, hidden: hidden };
    }
    function arrangeWindow(modal, layout) {
        var byKey = {};
        modal.querySelectorAll('.rm-col > [data-section]').forEach(function(s) { byKey[s.getAttribute('data-section')] = s; });
        windowCols(modal).forEach(function(col) {
            ((layout.cols || {})[col.getAttribute('data-col')] || []).forEach(function(k) {
                if (byKey[k]) { col.appendChild(byKey[k]); delete byKey[k]; }
            });
        });
        var hidden = layout.hidden || [];
        modal.querySelectorAll('.rm-col > [data-section]').forEach(function(s) {
            // A required section (a new technique's title form) is never hidden.
            s.hidden = hidden.indexOf(s.getAttribute('data-section')) !== -1 && !s.hasAttribute('data-section-required');
        });
        fitWindowColumns(modal);
    }
    function fitWindowColumns(modal) {
        var body = modal.querySelector('.rm-body');
        if (!body) return;
        var arranging = modal.classList.contains('is-arranging'), widths = [];
        windowCols(modal).forEach(function(col) {
            var shown = Array.prototype.some.call(col.children, function(el) {
                return !el.hidden && !el.classList.contains('rm-drop-marker') && (el.hasAttribute('data-section') || el.classList.contains('rm-note'));
            });
            col.classList.toggle('rm-col--empty', !shown);
            if (shown || arranging) widths.push(WINDOW_COL_WIDTHS[col.getAttribute('data-col')] || 'minmax(0, 1fr)');
        });
        body.style.setProperty('--rm-cols', widths.join(' ') || '1fr');
    }
    // Sections this window does not have (a new technique has no History; not every ATT&CK
    // technique has sub-techniques) keep their saved place and visibility, so arranging one window
    // never forgets how the fuller ones were arranged.
    function saveWindowLayout(modal) {
        var key = modal.getAttribute('data-layout-key');
        if (!key) return;
        var now = currentWindowLayout(modal), saved = readPref(key, null), present = {};
        Object.keys(now.cols).forEach(function(c) { now.cols[c].forEach(function(k) { present[k] = true; }); });
        if (saved && saved.cols) {
            Object.keys(saved.cols).forEach(function(c) {
                var list = now.cols[c] || (now.cols[c] = []);
                (saved.cols[c] || []).forEach(function(k, i) {
                    if (present[k] || list.indexOf(k) !== -1) return;
                    var after = i > 0 ? list.indexOf(saved.cols[c][i - 1]) : -1;
                    list.splice(after !== -1 ? after + 1 : Math.min(i, list.length), 0, k);
                });
            });
            (saved.hidden || []).forEach(function(k) { if (!present[k] && now.hidden.indexOf(k) === -1) now.hidden.push(k); });
        }
        writePref(key, now);
    }
    // Move sections stays on while the window is open (prev/next, Validate and Sync re-render it)
    // and goes off when it closes; on a page it lasts until the page is left.
    var windowArrangingKey = null;
    function setArranging(modal, on) {
        modal.classList.toggle('is-layout-edit', on);
        if (modal.closest('#modal-container')) windowArrangingKey = on ? modal.getAttribute('data-layout-key') : null;
    }
    function applyWindowLayout(modal) {
        // As the page drew it, for Reset; a page is restored again by htmx's first load event.
        if (!modal._tideDefaultLayout) modal._tideDefaultLayout = currentWindowLayout(modal);
        var saved = readPref(modal.getAttribute('data-layout-key'), null);
        var legacy = !saved && modal.getAttribute('data-layout-legacy');   // an older order-only pref
        var order = legacy && readPref(legacy, null), cols = windowCols(modal);
        if (Array.isArray(order) && cols.length) { saved = { cols: {}, hidden: [] }; saved.cols[cols[0].getAttribute('data-col')] = order; }
        if (saved && saved.cols) arrangeWindow(modal, saved); else fitWindowColumns(modal);
        if (modal.closest('#modal-container')) modal.classList.toggle('is-layout-edit', windowArrangingKey === modal.getAttribute('data-layout-key'));
    }

    // "…" › Sections opens the sections panel in place of the menu's items; Back returns. The list
    // is built as it opens: tick to show, untick to hide. The panel stays open while ticking
    // (data-keep-open), and the menu opens on its items again next time.
    function showSectionsPanel(menu, open) {
        var main = menu.querySelector('[data-rm-menu-main]'), panel = menu.querySelector('[data-rm-sections]');
        if (!main || !panel) return;
        main.hidden = open;
        panel.hidden = !open;
        menu.querySelectorAll('[data-rm-sub]').forEach(function(p) { p.hidden = true; });
    }
    // "…" › an item that opens a form in place of the menu's items, as Sections does (Create
    // baseline: window_ui sub_item + sub_panel). Back returns to the items.
    document.addEventListener('click', function(e) {
        var t = e.target.closest && e.target.closest('[data-rm-sub-open], [data-rm-sub-back]');
        if (!t) return;
        var menu = t.closest('.rh-more__menu'), name = t.getAttribute('data-rm-sub-open');
        var back = name ? null : t.closest('[data-rm-sub]').getAttribute('data-rm-sub');
        showSectionsPanel(menu, false);
        if (back) { menu.querySelector('[data-rm-sub-open="' + back + '"]').focus({ preventScroll: true }); return; }
        var panel = menu.querySelector('[data-rm-sub="' + name + '"]');
        menu.querySelector('[data-rm-menu-main]').hidden = true;
        panel.hidden = false;
        (panel.querySelector('input:not([type=hidden]), textarea') || panel.querySelector('[data-rm-sub-back]')).focus({ preventScroll: true });
    });
    function sectionLabel(s) {
        return s.getAttribute('data-section-label') || s.getAttribute('data-section');
    }
    function fillSectionsPanel(panel, modal) {
        var list = panel.querySelector('[data-rm-layout-list]');
        list.innerHTML = '';
        windowCols(modal).forEach(function(col) {
            windowSections(col).forEach(function(s) {
                var label = document.createElement('label'), box = document.createElement('input');
                label.className = 'rh-more__item rm-layout__item';
                box.type = 'checkbox';
                box.checked = !s.hidden;
                box.disabled = s.hasAttribute('data-section-required');
                box.setAttribute('data-rm-show', s.getAttribute('data-section'));
                label.appendChild(box);
                label.appendChild(document.createTextNode(sectionLabel(s)));
                list.appendChild(label);
            });
        });
        panel.querySelector('[data-rm-arrange]').checked = modal.classList.contains('is-layout-edit');
    }
    document.addEventListener('click', function(e) {
        var t = e.target.closest && e.target.closest('[data-rm-sections-open], [data-rm-sections-back]');
        if (!t) return;
        var menu = t.closest('.rh-more__menu'), open = t.hasAttribute('data-rm-sections-open');
        if (open) fillSectionsPanel(menu.querySelector('[data-rm-sections]'), layoutRoot(t));
        showSectionsPanel(menu, open);
        menu.querySelector(open ? '[data-rm-sections-back]' : '[data-rm-sections-open]').focus({ preventScroll: true });
    });
    document.addEventListener('change', function(e) {
        var box = e.target.closest && e.target.closest('[data-rm-show], [data-rm-arrange]');
        if (!box) return;
        var modal = layoutRoot(box);
        if (box.hasAttribute('data-rm-arrange')) { setArranging(modal, box.checked); return; }
        var s = modal.querySelector('.rm-col > [data-section="' + box.getAttribute('data-rm-show') + '"]');
        if (!s) return;
        s.hidden = !box.checked;
        fitWindowColumns(modal);
        saveWindowLayout(modal);
    });
    document.addEventListener('click', function(e) {
        var btn = e.target.closest && e.target.closest('[data-rm-layout-reset]');
        if (!btn) return;
        var modal = layoutRoot(btn);
        if (modal._tideDefaultLayout) arrangeWindow(modal, modal._tideDefaultLayout);
        try { localStorage.removeItem(modal.getAttribute('data-layout-key')); } catch (_) { /* storage blocked */ }
        closeMoreMenus(null);
    });

    // Drag a section by its handle to any column.
    var draggingSection = null, dropMarker = null;
    document.addEventListener('click', function(e) {
        // The handle sits in a <summary> on some sections: it must not open or close them.
        if (e.target.closest && e.target.closest('[data-rm-drag]')) { e.preventDefault(); e.stopPropagation(); }
    }, true);
    document.addEventListener('dragstart', function(e) {
        var handle = e.target.closest && e.target.closest('[data-rm-drag]');
        if (!handle) return;
        draggingSection = handle.closest('[data-section]');
        var modal = layoutRoot(draggingSection);
        modal.classList.add('is-arranging');
        fitWindowColumns(modal);
        draggingSection.classList.add('is-dragging');
        e.dataTransfer.effectAllowed = 'move';
        try {
            e.dataTransfer.setData('text/plain', draggingSection.getAttribute('data-section'));
            e.dataTransfer.setDragImage(draggingSection, 24, 16);
        } catch (_) { /* older browsers: default drag image */ }
    });
    document.addEventListener('dragover', function(e) {
        if (!draggingSection) return;
        var col = e.target.closest && e.target.closest('.rm-col[data-col]');
        if (!col || layoutRoot(col) !== layoutRoot(draggingSection)) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        var before = null;
        windowSections(col).some(function(s) {
            if (s === draggingSection || s.hidden) return false;
            var r = s.getBoundingClientRect();
            if (e.clientY < r.top + r.height / 2) { before = s; return true; }
            return false;
        });
        if (!dropMarker) { dropMarker = document.createElement('div'); dropMarker.className = 'rm-drop-marker'; }
        if (before) col.insertBefore(dropMarker, before); else col.appendChild(dropMarker);
    });
    document.addEventListener('drop', function(e) {
        if (!draggingSection || !dropMarker || !dropMarker.parentElement) return;
        e.preventDefault();
        dropMarker.parentElement.insertBefore(draggingSection, dropMarker);
    });
    document.addEventListener('dragend', function() {
        if (!draggingSection) return;
        var modal = layoutRoot(draggingSection);
        draggingSection.classList.remove('is-dragging');
        if (dropMarker) dropMarker.remove();
        modal.classList.remove('is-arranging');
        fitWindowColumns(modal);
        saveWindowLayout(modal);
        draggingSection = null;
    });
    // Move a section one place up or down (-1 / 1), or to the column to the 'left' or 'right'.
    function moveWindowSection(section, dir) {
        var col = section.parentElement, modal = layoutRoot(section);
        if (typeof dir === 'number') {
            var shown = windowSections(col).filter(function(s) { return !s.hidden; }), j = shown.indexOf(section) + dir;
            if (j < 0 || j >= shown.length) return;
            if (dir < 0) col.insertBefore(section, shown[j]); else col.insertBefore(shown[j], section);
        } else {
            var cols = windowCols(modal), ci = cols.indexOf(col) + (dir === 'left' ? -1 : 1);
            if (ci < 0 || ci >= cols.length) return;
            cols[ci].appendChild(section);
        }
        fitWindowColumns(modal);
        saveWindowLayout(modal);
        section.scrollIntoView({ block: 'nearest' });
    }
    // Or with the keyboard: arrow keys on a focused handle move its section. (Captured first, so
    // ← → don't also step to another rule.)
    document.addEventListener('keydown', function(e) {
        var handle = e.target.closest && e.target.closest('[data-rm-drag]');
        var dir = handle && { ArrowUp: -1, ArrowDown: 1, ArrowLeft: 'left', ArrowRight: 'right' }[e.key];
        if (!dir) return;
        e.preventDefault();
        e.stopPropagation();
        moveWindowSection(handle.closest('[data-section]'), dir);
        e.target.focus({ preventScroll: true });
    }, true);

    // ── Dashboard layout: the cards pack (pages/core/dashboard.html, the page and its editor) ──
    // The cards keep their order, across then down, and each goes in the first space it fits: a short
    // card beside a tall one leaves room under it for the next, where plain rows would leave a hole.
    // The grid's rows are fine tracks (--dash-track), and a card spans as many as its height and the
    // gap under it take: --dash-span, worked out here from the height the card has (its own, or the
    // one it was given) and again whenever that changes: a list folded away, a section's tiles
    // wrapping on a narrower window, a card resized or added in the editor. Until this has run, and
    // in a browser with no ResizeObserver, the grid lays the cards out in plain rows.
    var dashPackGrid = null, dashPackSizes = null, dashPackCards = null;
    // A card that lists things (data-layout: one of Home's lists, Connected Services, Built-in data) set
    // to Fit shows, in a height of its own, as many of its items as fit with the line that counts the
    // rest, none if not even one does; with no height, all of them. Set to Scroll it shows its first
    // data-shown (one of Home's lists' Items shown), whatever its height, or with none all of them.
    // Run again whenever the card changes size or is drawn again.
    function dashItems(card) {
        return Array.prototype.slice.call(card.querySelectorAll('[data-dash-preview] .rm-items > .rm-item, [data-dash-preview] > .integration-card'));
    }
    function dashShowItems(card, items, n) {
        var left = 0;
        items.forEach(function(item, i) {
            var out = i >= n;
            if (item.hidden !== out) item.hidden = out;
            if (out) left++;
        });
        card.querySelectorAll('[data-more-base]').forEach(function(line) {
            var total = (+line.getAttribute('data-more-base') || 0) + left;
            var count = line.querySelector('[data-more-count]'), words = line.querySelector('[data-more-n]');
            if (count) count.textContent = total ? ' (' + total + ' more)' : '';
            if (words) words.textContent = total;
            if (line.hasAttribute('data-more-only') && line.hidden !== !total) line.hidden = !total;
        });
    }
    function dashLayout(card) {
        if (!card.hasAttribute('data-layout')) return;
        var items = dashItems(card), body = card.querySelector('[data-dash-preview]'), fit = card.getAttribute('data-layout') === 'fit';
        var n = fit ? items.length : Math.min(items.length, +card.getAttribute('data-shown') || items.length);
        dashShowItems(card, items, n);
        if (!fit || !card.classList.contains('dash-card--fixed') || card.classList.contains('is-collapsed') || !body) return;
        while (n > 0 && body.scrollHeight > body.clientHeight + 1) dashShowItems(card, items, --n);
    }
    document.addEventListener('htmx:afterSwap', function(e) {
        var card = e.detail.target && e.detail.target.closest && e.detail.target.closest('[data-dash-card]');
        if (card) dashLayout(card);
    });
    function dashPackUnits(grid) {
        var rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16, cs = getComputedStyle(grid);
        return { track: parseFloat(cs.getPropertyValue('--dash-track')) * rem || 4, gap: parseFloat(cs.columnGap) || 0 };
    }
    function dashPackCard(card, units) {
        var span = String(Math.max(1, Math.ceil((card.getBoundingClientRect().height + units.gap) / units.track - 0.01)));
        if (card.style.getPropertyValue('--dash-span') !== span) card.style.setProperty('--dash-span', span);
    }
    function dashPack() {
        var grid = document.querySelector('[data-dash-grid]');
        if (grid === dashPackGrid) return;
        if (dashPackSizes) dashPackSizes.disconnect();
        if (dashPackCards) dashPackCards.disconnect();
        dashPackGrid = grid;
        dashPackSizes = dashPackCards = null;
        if (!grid || !window.ResizeObserver || !window.MutationObserver) return;
        var cards = function() { return Array.prototype.slice.call(grid.querySelectorAll(':scope > [data-dash-card]')); };
        dashPackSizes = new ResizeObserver(function(entries) {
            var units = dashPackUnits(grid);
            entries.forEach(function(entry) {
                if (entry.target.parentElement !== grid) return;
                dashLayout(entry.target);
                dashPackCard(entry.target, units);
            });
        });
        // Every card's span before the grid is packed, so the page is never drawn half laid out.
        var take = function() {
            var units = dashPackUnits(grid), all = cards();
            all.forEach(function(card) { dashLayout(card); dashPackCard(card, units); dashPackSizes.observe(card); });
            grid.classList.toggle('is-packed', all.length > 0);
        };
        take();
        dashPackCards = new MutationObserver(function(records) {
            records.forEach(function(record) {
                Array.prototype.forEach.call(record.removedNodes, function(node) {
                    if (node.nodeType === 1 && node.parentElement !== grid) dashPackSizes.unobserve(node);
                });
            });
            take();
        });
        dashPackCards.observe(grid, { childList: true });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', dashPack);
    else dashPack();
    ['htmx:afterSwap', 'htmx:historyRestore'].forEach(function(name) { document.addEventListener(name, dashPack); });

    // ── Dashboard editor (pages/core/dashboard.html?edit=1) ──
    // In the editing grid each [data-dash-card] looks as it will when saved. It moves by its handle (drag it, or the arrow keys on it), is resized by its corner
    // ([data-dash-resize]: drag it, or the arrow keys on it), and is removed with ×. Add copies a
    // <template data-dash-template>; a section can be added any number of times, and so can one of
    // Home's lists (data-type="list", which has no options: it shows what Home shows).
    // A section's options are in the page's one options panel: choosing the section (a click on it, or
    // its options button) moves its [data-dash-settings] in there, and its figures follow them as they
    // change. Save posts the name and the whole layout as JSON (the server checks it). Leaving with
    // unsaved changes asks first.
    var dashDirty = false, dashDragging = null, dashOpenCard = null, dashSizing = null;
    function dashGrid() { return document.querySelector('[data-dash-grid].is-editing'); }
    function dashCards(grid) { return Array.prototype.slice.call(grid.querySelectorAll(':scope > [data-dash-card]')); }
    function dashChanged() { dashDirty = true; }
    function dashInit() {
        dashDirty = false;
        dashOpenCard = null;
        document.body.classList.remove('dash-options-open', 'is-resizing-dash-card');
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', dashInit);
    else dashInit();
    document.addEventListener('htmx:afterSettle', function(e) { if (e.detail.target && e.detail.target.querySelector('[data-dash-grid]')) dashInit(); });

    // The options panel. A card is a CSS container, so its options can't be fixed to the window from
    // inside it: they move into the panel while their section is the one chosen, and back afterwards.
    function dashPanel() { return document.querySelector('[data-dash-options-panel]'); }
    // The card an element belongs to: the one it is in or, in the options panel, the section chosen.
    function dashCardOf(el) {
        return el.closest('[data-dash-card]') || (el.closest('[data-dash-options-panel]') ? dashOpenCard : null);
    }
    // A section's options, wherever they are just now.
    function dashSettings(card) {
        return card === dashOpenCard ? dashPanel().querySelector('[data-dash-settings]') : card.querySelector('[data-dash-settings]');
    }
    function dashClose(focus) {
        var card = dashOpenCard, panel = dashPanel();
        if (!card || !panel) return;
        var settings = panel.querySelector('[data-dash-settings]');
        dashIconClose();
        if (settings) {
            settings.hidden = true;
            card.insertBefore(settings, card.querySelector('[data-dash-preview]'));
        }
        panel.hidden = true;
        document.body.classList.remove('dash-options-open');
        card.classList.remove('is-open');
        dashOpenCard = null;
        var button = card.querySelector('[data-dash-options]');
        if (button) {
            button.setAttribute('aria-expanded', 'false');
            if (focus) button.focus({ preventScroll: true });
        }
    }
    function dashOpen(card) {
        var panel = dashPanel(), settings = card.querySelector('[data-dash-settings]');
        if (!panel || !settings || card === dashOpenCard) return;
        dashClose(false);
        dashOpenCard = card;
        panel.querySelector('[data-dash-options-slot]').appendChild(settings);
        settings.hidden = false;
        panel.querySelector('[data-dash-options-name]').textContent = card.querySelector('[data-dash-shown-name]').textContent;
        panel.hidden = false;
        document.body.classList.add('dash-options-open');
        card.classList.add('is-open');
        var button = card.querySelector('[data-dash-options]');
        if (button) button.setAttribute('aria-expanded', 'true');
        card.scrollIntoView({ block: 'nearest' });
        var first = settings.querySelector('[data-dash-name]');
        if (first) first.focus({ preventScroll: true });
    }

    function dashMove(card, dir) {
        var grid = card.parentElement, cards = dashCards(grid), j = cards.indexOf(card) + dir;
        if (j < 0 || j >= cards.length) return;
        if (dir < 0) grid.insertBefore(card, cards[j]); else grid.insertBefore(cards[j], card);
        dashChanged();
        card.scrollIntoView({ block: 'nearest' });
    }
    function dashFocus(card) {
        var el = card && (card.querySelector('[data-dash-text]') || card.querySelector('[data-dash-drag]'));
        if (el) el.focus({ preventScroll: true });
    }
    document.addEventListener('click', function(e) {
        if (!dashGrid() || !e.target.closest) return;
        if (e.target.closest('[data-dash-options-close]')) { dashClose(true); return; }
        var t = e.target.closest('[data-dash-remove], [data-dash-add], [data-dash-options]');
        if (t && !t.disabled) {
            if (t.hasAttribute('data-dash-add')) {
                var tpl = document.querySelector('template[data-dash-template="' + t.getAttribute('data-dash-add') + '"]');
                if (!tpl) return;
                var grid = dashGrid();
                grid.appendChild(tpl.content.cloneNode(true));
                var added = dashCards(grid).pop(), kind = added.getAttribute('data-type');
                if (kind === 'section' || kind === 'list') dashPreview(added);     // its figures, or its rows
                dashChanged();
                added.scrollIntoView({ block: 'nearest' });
                if (kind === 'section') dashOpen(added);                            // a new section: choose what it shows
                else dashFocus(added);
                return;
            }
            var card = t.closest('[data-dash-card]');
            if (t.hasAttribute('data-dash-options')) {
                if (card === dashOpenCard) dashClose(true); else dashOpen(card);
                return;
            }
            if (card === dashOpenCard) dashClose(false);
            var after = card.nextElementSibling || card.previousElementSibling;
            card.remove();
            dashChanged();
            if (after && after.hasAttribute('data-dash-card')) dashFocus(after);
            return;
        }
        // A click on a section or a list itself chooses it: its figures and rows are links on the page, but not here.
        var section = e.target.closest('[data-dash-grid].is-editing > [data-dash-card][data-type="section"], [data-dash-grid].is-editing > [data-dash-card][data-type="list"]');
        if (section && !e.target.closest('button, input, select, textarea, label')) {
            e.preventDefault();
            dashOpen(section);
        }
    });
    document.addEventListener('keydown', function(e) {
        if (e.key === 'Escape' && dashOpenCard && !dashIconFor && dashGrid()) {      // the icon picker closes first
            e.preventDefault();
            dashClose(true);
            return;
        }
        var handle = e.target.closest && e.target.closest('[data-dash-drag]');
        var dir = handle && { ArrowUp: -1, ArrowLeft: -1, ArrowDown: 1, ArrowRight: 1 }[e.key];
        if (!dir) return;
        e.preventDefault();
        dashMove(handle.closest('[data-dash-card]'), dir);
        handle.focus({ preventScroll: true });
    });
    document.addEventListener('input', function(e) {
        if (!e.target.closest) return;
        if (e.target.closest('[data-dash-text], [data-dash-name], [data-dash-editbar]')) dashDirty = true;
        // A section's name, as it is typed: on the section and on the panel.
        var name = e.target.closest('[data-dash-name]'), card = name && dashCardOf(name);
        if (!card) return;
        var shown = name.value.trim() || name.getAttribute('placeholder') || '';
        card.querySelector('[data-dash-shown-name]').textContent = shown;
        card.setAttribute('aria-label', shown);
        if (card === dashOpenCard) dashPanel().querySelector('[data-dash-options-name]').textContent = shown;
    });

    // Resizing. The corner sets a card's width in twelfths of the page (the grid's columns) and, once
    // it is drawn up or down, a height of its own in rows of the grid's --dash-row (a list or a text
    // block scrolls inside it; a section's tiles grow to fill it); a card never given one is as tall
    // as what it shows, and a double-click on the corner, or Delete, gives it that back. Its size
    // shows beside the corner while it changes, and the cards after it repack as it does.
    function dashLimits(grid) {
        var n = function(k, d) { return +grid.getAttribute(k) || d; };
        return { wMin: n('data-w-min', 2), wMax: n('data-w-max', 12), hMin: n('data-h-min', 4), hMax: n('data-h-max', 80) };
    }
    function dashRowPx(grid) {
        var row = getComputedStyle(grid).getPropertyValue('--dash-row').trim();
        var px = parseFloat(row) * (/rem$/.test(row) ? parseFloat(getComputedStyle(document.documentElement).fontSize) : 1);
        return px > 0 ? px : 20;
    }
    function dashSize(card, w, h) {
        var old = +card.getAttribute('data-w');
        if (w !== old) {
            card.classList.remove('dash-w-' + old);
            card.classList.add('dash-w-' + w);
            card.setAttribute('data-w', w);
        }
        card.setAttribute('data-h', h);
        card.classList.toggle('dash-card--fixed', h > 0);
        if (h > 0) card.style.setProperty('--dash-h', h); else card.style.removeProperty('--dash-h');
    }
    // A section given a height is never shorter than its tiles need (they don't scroll: style.css), so
    // a height below that is brought up to it: the size shown and saved is the size the card has.
    function dashFit(card, h, rowPx, lim) {
        if (!h || card.getAttribute('data-type') !== 'section' || card.hasAttribute('data-layout')) return h;
        var need = Math.ceil(card.getBoundingClientRect().height / rowPx - 0.01);
        if (need <= h) return h;
        h = Math.min(lim.hMax, need);
        dashSize(card, +card.getAttribute('data-w'), h);
        return h;
    }
    function dashSizeLabel(card, rowPx) {
        var label = card.querySelector('[data-dash-size]');
        if (!label) return;
        var h = +card.getAttribute('data-h'), tall = !card.querySelector('[data-dash-resize-wide]');
        label.textContent = card.getAttribute('data-w') + ' of 12 wide'
            + (!tall ? '' : h ? ', ' + Math.round(h * rowPx) + ' px tall' : ', its own height');
    }
    function dashSizingEnd(e) {
        var s = dashSizing;
        if (!s || (e && e.pointerId !== s.id)) return;
        dashSizing = null;
        s.card.classList.remove('is-resizing');
        document.body.classList.remove('is-resizing-dash-card');
    }
    document.addEventListener('pointerdown', function(e) {
        var handle = e.target.closest && e.target.closest('[data-dash-resize]'), grid = handle && dashGrid();
        if (!grid || e.button) return;
        e.preventDefault();
        var card = handle.closest('[data-dash-card]'), g = grid.getBoundingClientRect(), r = card.getBoundingClientRect();
        var gap = parseFloat(getComputedStyle(grid).columnGap) || 0;
        dashSizing = { card: card, id: e.pointerId, left: r.left, top: r.top, startY: e.clientY, gap: gap,
                       col: (g.width - 11 * gap) / 12 + gap, row: dashRowPx(grid), lim: dashLimits(grid),
                       wide: handle.hasAttribute('data-dash-resize-wide'), tall: +card.getAttribute('data-h') > 0 };
        try { handle.setPointerCapture(e.pointerId); } catch (_) { /* the page still gets the moves */ }
        card.classList.add('is-resizing');
        document.body.classList.add('is-resizing-dash-card');
        dashSizeLabel(card, dashSizing.row);
        handle.focus({ preventScroll: true });
    });
    document.addEventListener('pointermove', function(e) {
        var s = dashSizing;
        if (!s || e.pointerId !== s.id) return;
        var clamp = function(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); };
        var w = clamp(Math.round((e.clientX - s.left + s.gap) / s.col), s.lim.wMin, s.lim.wMax);
        // A height follows only once the corner has been drawn up or down: a sideways drag leaves a card its own.
        if (!s.wide && !s.tall && Math.abs(e.clientY - s.startY) > 12) s.tall = true;
        var h = s.tall ? clamp(Math.round((e.clientY - s.top) / s.row), s.lim.hMin, s.lim.hMax) : 0;
        var was = s.card.getAttribute('data-w') + ' ' + s.card.getAttribute('data-h');
        if (w + ' ' + h !== was) {
            dashSize(s.card, w, h);
            dashFit(s.card, h, s.row, s.lim);
            if (s.card.getAttribute('data-w') + ' ' + s.card.getAttribute('data-h') !== was) dashChanged();
        }
        dashSizeLabel(s.card, s.row);
    });
    document.addEventListener('pointerup', dashSizingEnd);
    document.addEventListener('pointercancel', dashSizingEnd);
    document.addEventListener('dblclick', function(e) {
        var handle = e.target.closest && e.target.closest('[data-dash-resize]');
        if (!handle || !dashGrid() || handle.hasAttribute('data-dash-resize-wide')) return;
        var card = handle.closest('[data-dash-card]');
        if (!+card.getAttribute('data-h')) return;
        dashSize(card, +card.getAttribute('data-w'), 0);
        dashChanged();
        dashSizeLabel(card, dashRowPx(dashGrid()));
    });
    document.addEventListener('focusin', function(e) {
        var handle = e.target.closest && e.target.closest('[data-dash-resize]');
        if (handle && dashGrid()) dashSizeLabel(handle.closest('[data-dash-card]'), dashRowPx(dashGrid()));
    });
    document.addEventListener('keydown', function(e) {
        var handle = e.target.closest && e.target.closest('[data-dash-resize]'), grid = handle && dashGrid();
        if (!grid) return;
        var card = handle.closest('[data-dash-card]'), lim = dashLimits(grid), row = dashRowPx(grid);
        var w = +card.getAttribute('data-w'), h = +card.getAttribute('data-h'), tall = !handle.hasAttribute('data-dash-resize-wide');
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
            w = Math.max(lim.wMin, Math.min(lim.wMax, w + (e.key === 'ArrowRight' ? 1 : -1)));
        } else if (tall && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
            if (!h) h = Math.round(card.getBoundingClientRect().height / row);       // from the height it has now
            h = Math.max(lim.hMin, Math.min(lim.hMax, h + (e.key === 'ArrowDown' ? 1 : -1)));
        } else if (tall && (e.key === 'Delete' || e.key === 'Backspace')) {
            h = 0;
        } else {
            return;
        }
        e.preventDefault();
        dashSize(card, w, h);
        dashFit(card, h, row, lim);
        dashChanged();
        dashSizeLabel(card, row);
    });

    // A card as the server stores it: its width, its height if it was given one, and what it shows. A
    // section: its name, the cards it shows, its filters (each [data-dash-filter] by name; ticked
    // boxes of one name make a list) and what it compares with, read from its options wherever they are.
    function dashCardData(c) {
        var card = { type: c.getAttribute('data-type'), w: +c.getAttribute('data-w') }, text = c.querySelector('[data-dash-text]');
        if (+c.getAttribute('data-h') > 0) card.h = +c.getAttribute('data-h');
        if (text) card.text = text.value;
        if (c.getAttribute('data-layout') === 'fit') card.fit = true;          // a card that lists things, set to Fit
        if (card.type === 'list') card.list = c.getAttribute('data-list');     // one of Home's lists: its Layout and Items shown are its options
        if (card.type === 'list' && !card.fit && +c.getAttribute('data-shown')) card.shown = +c.getAttribute('data-shown');
        if (card.type !== 'section') return card;
        var s = dashSettings(c);
        card.source = c.getAttribute('data-source');
        card.name = s.querySelector('[data-dash-name]').value;
        card.icon = c.getAttribute('data-icon') || '';
        var compare = s.querySelector('[data-dash-compare]');
        card.compare = compare ? compare.value : '';
        card.metrics = Array.prototype.map.call(s.querySelectorAll('[data-dash-metric]:checked'), function(b) { return b.value; });
        card.filters = {};
        s.querySelectorAll('[data-dash-filter]').forEach(function(el) {
            var key = el.getAttribute('data-dash-filter');
            if (el.type === 'checkbox') {
                card.filters[key] = card.filters[key] || [];
                if (el.checked) card.filters[key].push(el.value);
            } else if (el.value !== '') {
                card.filters[key] = el.value;
            }
        });
        return card;
    }
    // A section's icon: its button opens the page's one icon picker beside it. Picking an icon sets
    // the section's data-icon ('' = its source's own) and redraws the button. Esc, a click outside
    // or picking closes it; it goes back to the page so removing a section never takes it along.
    var dashIconFor = null;
    function dashIconPicker() { return document.querySelector('[data-dash-iconpicker]'); }
    function dashIconClose() {
        var picker = dashIconPicker();
        if (!picker || picker.hidden) return;
        picker.hidden = true;
        document.body.appendChild(picker);
        if (dashIconFor) dashIconFor.setAttribute('aria-expanded', 'false');
        dashIconFor = null;
    }
    function dashIconFilter(text) {
        var matches = TIDE.searchMatcher(text);
        dashIconPicker().querySelectorAll('.dash-iconpicker__opt').forEach(function(b) {
            b.hidden = !!matches && !matches(b.getAttribute('data-dash-icon-pick'));
        });
    }
    document.addEventListener('click', function(e) {
        var picker = dashIconPicker();
        if (!picker || !e.target.closest) return;
        var toggle = e.target.closest('[data-dash-icon-toggle]');
        if (toggle) {
            var reopen = dashIconFor !== toggle || picker.hidden;
            dashIconClose();
            if (!reopen) return;
            var current = dashCardOf(toggle).getAttribute('data-icon') || '';
            picker.querySelectorAll('[data-dash-icon-pick]').forEach(function(b) {
                b.classList.toggle('is-current', b.getAttribute('data-dash-icon-pick') === current);
            });
            toggle.parentElement.appendChild(picker);
            picker.hidden = false;
            dashIconFor = toggle;
            toggle.setAttribute('aria-expanded', 'true');
            var search = picker.querySelector('[data-dash-icon-search]');
            search.value = '';
            dashIconFilter('');
            search.focus({ preventScroll: true });
            return;
        }
        var pick = e.target.closest('[data-dash-icon-pick]');
        if (pick && dashIconFor) {
            var name = pick.getAttribute('data-dash-icon-pick'), button = dashIconFor;
            var shown = picker.querySelector('[data-dash-icon-pick="' + (name || button.getAttribute('data-default-icon')) + '"] svg');
            var owner = dashCardOf(button), head = owner.querySelector('[data-dash-shown-icon]');
            owner.setAttribute('data-icon', name);
            if (shown) {
                var svg = shown.cloneNode(true);
                svg.setAttribute('width', '20');
                svg.setAttribute('height', '20');
                button.replaceChildren(svg);
                if (head) head.replaceChildren(svg.cloneNode(true));      // the section's heading shows it too
            }
            dashDirty = true;
            dashIconClose();
            button.focus({ preventScroll: true });
            return;
        }
        if (!e.target.closest('[data-dash-iconpicker]')) dashIconClose();
    });
    document.addEventListener('input', function(e) {
        if (e.target.closest && e.target.closest('[data-dash-icon-search]')) dashIconFilter(e.target.value);
    });
    document.addEventListener('keydown', function(e) {
        if (e.key !== 'Escape' || !dashIconFor) return;
        e.preventDefault();
        var button = dashIconFor;
        dashIconClose();
        button.focus({ preventScroll: true });
    });

    // The section's cards as its settings stand, from the server (the same partial the page shows).
    var dashPreviewTimers = new WeakMap();
    function dashPreview(card) {
        var target = card.querySelector('[data-dash-preview]');
        if (!target) return;
        clearTimeout(dashPreviewTimers.get(card));
        dashPreviewTimers.set(card, setTimeout(function() {
            htmx.ajax('POST', '/api/dashboard/preview', {
                source: target, target: target, swap: 'innerHTML', values: { card: JSON.stringify(dashCardData(card)) },
            });
        }, 350));
    }
    ['change', 'input'].forEach(function(name) {
        document.addEventListener(name, function(e) {
            var settings = e.target.closest && e.target.closest('[data-dash-settings]');
            if (!settings || !dashGrid()) return;
            if (name === 'input' && e.target.type !== 'text' && e.target.type !== 'number') return;
            dashDirty = true;
            if (e.target.matches('[data-dash-layout]')) {                  // Scroll or Fit: nothing to fetch
                var card = dashCardOf(settings), items = settings.querySelector('[data-dash-items-field]');
                card.setAttribute('data-layout', e.target.value);
                if (items) items.hidden = e.target.value === 'fit';         // Items shown is Scroll's
                dashLayout(card);
                return;
            }
            if (e.target.matches('[data-dash-items]')) {                   // Items shown: its rows are drawn, hidden
                var n = Math.round(+e.target.value), listCard = dashCardOf(settings);
                if (n >= 1 && n <= (+e.target.max || n)) {
                    listCard.setAttribute('data-shown', n);
                    dashLayout(listCard);
                } else if (name === 'change') {
                    e.target.value = listCard.getAttribute('data-shown');    // left out of range: back to what it shows
                }
                return;
            }
            dashPreview(dashCardOf(settings));
        });
    });

    // Drag: the card follows the pointer, landing before or after the card under it: before when the
    // pointer is in that card's top left half, after in its bottom right (the order runs across, then
    // down), whatever the card's shape. Landing moves the cards about, so the next landing waits for
    // the pointer to have moved on: otherwise the card that slid under it would send it straight back.
    var dashLanded = null;
    document.addEventListener('dragstart', function(e) {
        var handle = e.target.closest && e.target.closest('[data-dash-drag]');
        if (!handle) return;
        dashLanded = null;
        dashDragging = handle.closest('[data-dash-card]');
        dashDragging.classList.add('is-dragging');
        e.dataTransfer.effectAllowed = 'move';
        try {
            e.dataTransfer.setData('text/plain', dashDragging.getAttribute('data-type'));
            e.dataTransfer.setDragImage(dashDragging, 24, 16);
        } catch (_) { /* older browsers: default drag image */ }
    });
    document.addEventListener('dragover', function(e) {
        if (!dashDragging) return;
        var grid = e.target.closest && e.target.closest('[data-dash-grid]');
        if (grid !== dashDragging.parentElement) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        var over = e.target.closest('[data-dash-card]');
        if (over === dashDragging) return;
        if (dashLanded && Math.abs(e.clientX - dashLanded.x) < 24 && Math.abs(e.clientY - dashLanded.y) < 24) return;
        if (!over) {
            // An empty space, such as the room under a short card: after the last card that starts
            // above the pointer (every card after it starts lower down), so it lands in that space
            // if it fits there.
            var others = dashCards(grid).filter(function(c) { return c !== dashDragging; });
            var above = others.filter(function(c) { return c.getBoundingClientRect().top <= e.clientY; });
            var next = (above.length ? above[above.length - 1].nextElementSibling : others[0]) || null;
            if (next === dashDragging) next = dashDragging.nextElementSibling;
            if (dashDragging.nextElementSibling === next) return;
            grid.insertBefore(dashDragging, next || null);
            dashLanded = { x: e.clientX, y: e.clientY };
            return;
        }
        var r = over.getBoundingClientRect();
        var after = (e.clientX - r.left) / r.width + (e.clientY - r.top) / r.height > 1;
        var ref = after ? over.nextElementSibling : over;
        if (ref === dashDragging) return;
        grid.insertBefore(dashDragging, ref);
        dashLanded = { x: e.clientX, y: e.clientY };
    });
    document.addEventListener('drop', function(e) { if (dashDragging) e.preventDefault(); });
    document.addEventListener('dragend', function() {
        if (!dashDragging) return;
        dashDragging.classList.remove('is-dragging');
        dashDragging = null;
        dashChanged();
    });

    document.addEventListener('submit', function(e) {
        var form = e.target.closest && e.target.closest('[data-dash-save]');
        if (!form) return;
        form.querySelector('[data-dash-layout-field]').value = JSON.stringify(dashCards(dashGrid()).map(dashCardData));
    }, true);
    document.addEventListener('htmx:beforeOnLoad', function(e) {
        if (e.detail.elt && e.detail.elt.matches && e.detail.elt.matches('[data-dash-save]') && e.detail.xhr.status < 300) dashDirty = false;
    });
    document.addEventListener('htmx:beforeRequest', function(e) {
        if (!dashDirty || !dashGrid() || !e.detail.boosted || (e.detail.elt.closest && e.detail.elt.closest('[data-dash-cancel]'))) return;
        if (window.confirm('Leave without saving this dashboard?')) dashDirty = false;
        else e.preventDefault();
    });
    window.addEventListener('beforeunload', function(e) {
        if (dashDirty && dashGrid()) { e.preventDefault(); e.returnValue = ''; }
    });

    // ── Hover tips: one for the whole app ──
    // Any element with a title gets TIDE's own tip, on hover and on keyboard focus: one look and one
    // delay everywhere, above the element (below when there's no room; beside it in the sidebar), never
    // clipped by a scrolling box. Write a plain title="…", as a plain <select> for a choice. While the
    // pointer is on an element, its title and those of the elements round it are held aside, so the
    // browser's own tip doesn't show as well, and given back when it leaves. data-tooltip is the same
    // tip with no title at all: the collapsed sidebar's labels, which don't show while it is expanded.
    var TIP_SKIP = 'iframe, input[pattern], textarea[pattern]';
    var tipEl = null, tipFor = null, tipTimer = null, tipHiddenAt = 0, heldTitles = [];
    function tipText(el) { return el.getAttribute('data-tooltip') || el.__tideTitle || el.getAttribute('title') || ''; }
    // An element's title, held aside or not: for a script that reads one (the Heatmap's search).
    TIDE.titleOf = function(el) { return el.getAttribute('title') || el.__tideTitle || ''; };
    function giveBackTitle(el) {
        if (!el.hasAttribute('title') && el.__tideTitle) el.setAttribute('title', el.__tideTitle);
        el.__tideTitle = undefined;
    }
    // Hold aside the titles round the element under the pointer, give back those it has left, and
    // return the element whose tip it is (the innermost with one), if any.
    function holdTitles(target) {
        var chain = [], owner = null;
        for (var n = target; n && n.nodeType === 1; n = n.parentElement) {
            if (n.hasAttribute('title') && !n.matches(TIP_SKIP)) {
                n.__tideTitle = n.getAttribute('title');
                n.removeAttribute('title');
                // An icon button's title is its name: keep one for screen readers while it is held.
                if (!n.textContent.trim() && !n.hasAttribute('aria-label') && !n.hasAttribute('aria-labelledby')) n.setAttribute('aria-label', n.__tideTitle);
            }
            if (n.__tideTitle !== undefined) chain.push(n);
            if (!owner && (n.__tideTitle || n.hasAttribute('data-tooltip'))) owner = n;
        }
        heldTitles.forEach(function(el) { if (chain.indexOf(el) < 0) giveBackTitle(el); });
        heldTitles = chain;
        if (owner && !owner.__tideTitle && owner.closest('.sidebar.expanded')) owner = null;
        return owner;
    }
    function hideTip() {
        clearTimeout(tipTimer);
        if (tipFor) tipHiddenAt = Date.now();
        tipFor = null;
        if (tipEl) tipEl.hidden = true;
    }
    function showTip(el) {
        var text = tipText(el).trim();
        if (!text || !el.isConnected) return;
        if (!tipEl) {
            tipEl = document.createElement('div');
            tipEl.id = 'tide-tip';
            tipEl.className = 'tide-tip';
            tipEl.setAttribute('role', 'tooltip');
            document.body.appendChild(tipEl);
        }
        tipEl.textContent = text;
        tipEl.hidden = false;
        tipFor = el;
        var r = el.getBoundingClientRect(), w = tipEl.offsetWidth, h = tipEl.offsetHeight, gap = 8;
        var vw = document.documentElement.clientWidth, vh = document.documentElement.clientHeight, left, top;
        if (el.closest('.sidebar')) {
            left = r.right + gap + 2;
            top = r.top + (r.height - h) / 2;
        } else {
            left = r.left + (r.width - w) / 2;
            top = r.top - h - gap;
            if (top < 4) top = r.bottom + gap;
        }
        tipEl.style.left = Math.round(Math.max(8, Math.min(left, vw - w - 8))) + 'px';
        tipEl.style.top = Math.round(Math.max(4, Math.min(top, vh - h - 4))) + 'px';
    }
    // Shown after a moment, or at once when moving along from another tip.
    function scheduleTip(el) {
        clearTimeout(tipTimer);
        if (tipFor === el) return;
        if (tipFor) hideTip();
        tipTimer = setTimeout(function() { showTip(el); }, Date.now() - tipHiddenAt < 300 ? 0 : 450);
    }
    document.addEventListener('mouseover', function(e) {
        var owner = holdTitles(e.target);
        if (owner) scheduleTip(owner);
        else hideTip();
    }, true);
    document.addEventListener('mouseout', function(e) {
        if (e.relatedTarget) return;                  // onto another element: its mouseover deals with it
        holdTitles(null);
        hideTip();
    }, true);
    document.addEventListener('focusin', function(e) {
        var el = e.target;
        if (!el.matches || !el.matches(':focus-visible') || el.matches(TIP_SKIP)) return;
        if (el.hasAttribute('title') || el.__tideTitle || (el.hasAttribute('data-tooltip') && !el.closest('.sidebar.expanded'))) scheduleTip(el);
    });
    document.addEventListener('focusout', function(e) { if (e.target === tipFor) hideTip(); else clearTimeout(tipTimer); });
    document.addEventListener('mousedown', hideTip, true);
    document.addEventListener('keydown', function(e) { if (e.key === 'Escape') hideTip(); }, true);
    document.addEventListener('scroll', hideTip, true);
    document.addEventListener('htmx:afterSwap', function() { if (tipFor && !tipFor.isConnected) hideTip(); });

    // ── Figure tips on screen: a figure card's breakdown (.metric-card--tip > .metric-tip) ──
    // style.css opens it under its card on hover or focus. Here it is placed centred under the card and
    // kept in the window, clear of the sidebar and of the dashboard editor's options panel: a card at the
    // start of a wrapped row, or in the page's left-hand column, would otherwise open it under the
    // sidebar. Where there is no room below it opens above.
    function placeMetricTip(card, again) {
        var tip = card.querySelector(':scope > .metric-tip');
        if (!tip) return;
        tip.style.left = tip.style.right = tip.style.transform = tip.style.top = tip.style.bottom = '';
        var r = tip.getBoundingClientRect();
        if (!r.width) {                             // not showing yet: once more, when it is
            if (!again) requestAnimationFrame(function() { placeMetricTip(card, true); });
            return;
        }
        var c = card.getBoundingClientRect(), lo = 8, hi = document.documentElement.clientWidth - 8;
        var sidebar = document.querySelector('.sidebar'), panel = document.querySelector('[data-dash-options-panel]:not([hidden])');
        if (sidebar && sidebar.offsetWidth) lo = Math.max(lo, sidebar.getBoundingClientRect().right + 8);
        if (panel) hi = Math.min(hi, panel.getBoundingClientRect().left - 8);
        var left = Math.max(lo, Math.min(c.left + (c.width - r.width) / 2, hi - r.width));
        tip.style.left = Math.round(left - c.left - card.clientLeft) + 'px';
        tip.style.right = 'auto';
        tip.style.transform = 'none';
        var vh = document.documentElement.clientHeight;
        if (r.bottom > vh - 4 && c.top - r.height - 6 >= 4) {
            tip.style.top = 'auto';
            tip.style.bottom = 'calc(100% + 6px)';
        }
    }
    document.addEventListener('mouseover', function(e) {
        var card = e.target.closest && e.target.closest('.metric-card--tip');
        if (card && !(e.relatedTarget && card.contains(e.relatedTarget))) placeMetricTip(card);
    });
    document.addEventListener('focusin', function(e) {
        var card = e.target.closest && e.target.closest('.metric-card--tip');
        if (card) placeMetricTip(card);
    });

    // ── Folds remembered: one mechanism for every fold that keeps its state ──
    // A fold is a <details data-fold="name">, a panel folded by its head (.rm-panel / .sys-section
    // [data-fold]) or a sidebar nav group. Whether it is open is kept per browser in the JSON object
    // named by its nearest [data-fold-store] (a page's, a list's, the sidebar's); a window's folds
    // without one share tide.ruleModalFolds. A <details> drawn open fires a toggle as it is added,
    // before its saved state is applied: only toggles after that are saved, or a list redrawn by
    // htmx would save its defaults over what was chosen.
    function foldStoreKey(el) {
        var store = el.closest('[data-fold-store]');
        if (store) return store.getAttribute('data-fold-store');
        return el.closest('#modal-container') ? 'tide.ruleModalFolds' : 'tide.pageFolds';
    }
    function savedFold(el) { return (readPref(foldStoreKey(el), {}) || {})[el.getAttribute('data-fold')]; }
    function saveFold(el, open) {
        var key = foldStoreKey(el), folds = readPref(key, {}) || {};
        folds[el.getAttribute('data-fold')] = open;
        writePref(key, folds);
    }
    function applyFolds(root) {
        if (!root || !root.querySelectorAll) return;
        var folds = Array.prototype.slice.call(root.querySelectorAll('details[data-fold]'));
        if (root.matches && root.matches('details[data-fold]')) folds.push(root);
        folds.forEach(function(d) {
            if (d.__tideFold) return;
            d.__tideFold = 'applying';
            var open = savedFold(d);
            if (typeof open === 'boolean' && d.open !== open) d.open = open;
            // After the toggle that setting it fires, if any, so that one isn't taken for a choice either.
            setTimeout(function() { d.__tideFold = 'ready'; }, 0);
        });
    }
    document.addEventListener('toggle', function(e) {
        var d = e.target;
        if (d.matches && d.matches('details[data-fold]') && d.__tideFold === 'ready') saveFold(d, d.open);
    }, true);
    // Straight after a swap, before it is painted (htmx:load comes only once the swap has settled, so
    // a fold drawn open would show open for a moment before closing), and on whatever htmx loads.
    document.addEventListener('htmx:afterSwap', function(e) { applyFolds(e.detail && e.detail.target); });
    document.addEventListener('htmx:load', function(e) { applyFolds(e.target); });
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function() { applyFolds(document); });
    else applyFolds(document);
    // Open or close every fold under ``scope`` (a page's Expand all / Collapse all), remembered.
    window.tideSetFolds = function(scope, open) {
        var root = scope ? document.querySelector(scope) : document;
        if (!root) return;
        root.querySelectorAll('details[data-fold]').forEach(function(d) { d.open = open; saveFold(d, open); });
    };

    // A panel as it was left: folded, or open (one drawn folded, as History in the rule window, too).
    function restorePanel(panel) {
        var open = savedFold(panel);
        if (open === false && !panel.hasAttribute('data-section-required')) setPanelCollapsed(panel, true);
        else if (open === true) setPanelCollapsed(panel, false);
    }
    function setPanelCollapsed(panel, collapsed) {
        panel.classList.toggle('is-collapsed', collapsed);
        var btn = panel.querySelector('[data-rm-collapse]');
        if (btn) btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
    }
    // The whole head row folds a window panel, as a <summary> does, except its own controls.
    document.addEventListener('click', function(e) {
        if (!e.target.closest) return;
        var btn = e.target.closest('[data-rm-collapse]');
        var panel;
        if (btn) {
            panel = btn.closest('.rm-panel[data-fold], .sys-section[data-fold]');
        } else {
            var head = e.target.closest('.rm-panel[data-fold] > .rm-panel__head');
            if (!head || e.target.closest('a, button, input, select, textarea, label, [data-more]')) return;
            if (window.getSelection && String(window.getSelection())) return;
            panel = head.parentElement;
        }
        if (!panel) return;
        var collapsed = !panel.classList.contains('is-collapsed');
        setPanelCollapsed(panel, collapsed);
        saveFold(panel, !collapsed);
    }, true);

    // Page sections (a system's Baselines / Devices / Heatmap: a container with data-fold-store,
    // under a page's layout root; a window restores itself on swap, below): restore open/closed
    // state and arrangement on a full load and on every boosted navigation, which swaps the body
    // without a load event.
    function restorePageSections(root) {
        var scope = root && root.querySelectorAll ? root : document;
        function within(sel) {
            var found = Array.prototype.slice.call(scope.querySelectorAll(sel));
            if (scope.matches && scope.matches(sel)) found.push(scope);
            return found;
        }
        within('[data-fold-store]').forEach(function(col) {
            col.querySelectorAll(':scope > [data-fold]:not(details)').forEach(restorePanel);
        });
        within('[data-layout-key]:not(.rule-modal)').forEach(applyWindowLayout);
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function() { restorePageSections(); });
    else restorePageSections();
    document.addEventListener('htmx:load', function(e) { restorePageSections(e.target); });
    // A store's panels drawn again by htmx (a tab or list that asks for itself again, as a simulation's
    // Dashboard every 15 s): as they were left, straight after the swap, before it is painted, so a
    // folded one doesn't open for a moment, and wherever the store sits in what was swapped.
    document.addEventListener('htmx:afterSwap', function(e) {
        var root = e.detail && e.detail.target;
        if (!root || !root.querySelectorAll) return;
        var stores = Array.prototype.slice.call(root.querySelectorAll('[data-fold-store]'));
        if (root.matches && root.matches('[data-fold-store]')) stores.push(root);
        stores.forEach(function(col) { col.querySelectorAll(':scope > [data-fold]:not(details)').forEach(restorePanel); });
    });

    // ATT&CK picker (components/mitre_picker.html): tactic, then technique, as often as needed.
    // Chosen techniques are listed as pills with their names; `technique_ids` carries them and
    // `tactic` the first one's tactic. A technique can sit under several tactics (T1078 is under
    // four), so each keeps the tactic it was picked under; one already chosen keeps the form's
    // tactic if it is one of its own, else its first.
    function initMitrePicker(root) {
        if (root.dataset.ready) return;
        root.dataset.ready = '1';
        var groups = JSON.parse(root.querySelector('[data-mitre-groups]').textContent || '[]');
        var lookup = {};
        groups.forEach(function(g) {
            g.options.forEach(function(o) {
                if (!lookup[o.id]) lookup[o.id] = { name: o.name, tactics: [] };
                lookup[o.id].tactics.push(g.tactic);
            });
        });
        var value = root.querySelector('[data-mitre-value]'), tacticOut = root.querySelector('[data-mitre-tactic]');
        var list = root.querySelector('[data-mitre-list]'), empty = root.querySelector('[data-mitre-empty]');
        var tacticSel = root.querySelector('[data-mitre-tactic-select]'), techSel = root.querySelector('[data-mitre-technique-select]');
        var ids = (value.value || '').split(',').map(function(v) { return v.trim().toUpperCase(); }).filter(Boolean);
        var chosenUnder = {}, current = tacticOut.value;
        ids.forEach(function(id) {
            var tactics = (lookup[id] || {}).tactics || [];
            chosenUnder[id] = tactics.indexOf(current) !== -1 ? current : (tactics[0] || '');
        });

        function render() {
            list.innerHTML = '';
            ids.forEach(function(id) {
                var info = { name: (lookup[id] || {}).name, tactic: chosenUnder[id] }, li = document.createElement('li');
                var pill = document.createElement('span');
                pill.className = 'mitre-pill mitre-neutral mitre-sm';
                pill.textContent = id;
                var name = document.createElement('span');
                name.className = 'rm-mitre__name';
                name.textContent = info.name || 'Unknown technique';
                if (info.tactic) { var small = document.createElement('small'); small.textContent = info.tactic; name.appendChild(small); }
                var rm = document.createElement('button');
                rm.type = 'button';
                rm.className = 'rm-x';
                rm.title = 'Remove ' + id;
                rm.setAttribute('aria-label', 'Remove ' + id);
                rm.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>';
                rm.addEventListener('click', function() { ids.splice(ids.indexOf(id), 1); render(); });
                li.appendChild(pill); li.appendChild(name); li.appendChild(rm);
                list.appendChild(li);
            });
            empty.hidden = ids.length > 0;
            value.value = ids.join(', ');
            tacticOut.value = ids.length ? (chosenUnder[ids[0]] || '') : '';
            fillTechniques();
        }
        function fillTechniques() {
            var group = groups.filter(function(g) { return g.tactic === tacticSel.value; })[0];
            techSel.innerHTML = '';
            var first = document.createElement('option');
            first.value = '';
            first.textContent = group ? 'Technique…' : 'Choose a tactic first';
            techSel.appendChild(first);
            techSel.disabled = !group;
            (group ? group.options : []).forEach(function(o) {
                var opt = document.createElement('option');
                opt.value = o.id;
                opt.textContent = o.id + ' - ' + o.name;
                opt.disabled = ids.indexOf(o.id) !== -1;
                techSel.appendChild(opt);
            });
        }
        tacticSel.addEventListener('change', fillTechniques);
        techSel.addEventListener('change', function() {
            if (techSel.value && ids.indexOf(techSel.value) === -1) {
                ids.push(techSel.value);
                chosenUnder[techSel.value] = tacticSel.value;
            }
            render();
        });
        render();
    }
    function initMitrePickers(scope) {
        (scope && scope.querySelectorAll ? scope : document).querySelectorAll('[data-mitre-picker]').forEach(initMitrePicker);
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function() { initMitrePickers(); });
    else initMitrePickers();
    document.addEventListener('htmx:load', function(e) { initMitrePickers(e.target); });

    // A panel that asks for itself again ([data-live-poll], a simulation's on Simulations → Run). When an
    // action's own answer draws the panel again first, the question still on its way would come back out
    // of date and draw it once more, closing a menu or dialog just opened: it is called off as its poller
    // goes (htmx cleans an element up before it removes it). Not the one whose answer is being drawn
    // (data-answered, from its answer arriving until it asks again).
    function livePoll(e) { var elt = e.target; return elt && elt.hasAttribute && elt.hasAttribute('data-live-poll') ? elt : null; }
    document.addEventListener('htmx:beforeRequest', function(e) { var p = livePoll(e); if (p) p.removeAttribute('data-answered'); });
    document.addEventListener('htmx:beforeOnLoad', function(e) { var p = livePoll(e); if (p) p.setAttribute('data-answered', ''); });
    document.addEventListener('htmx:beforeCleanupElement', function(e) {
        var p = livePoll(e);
        if (p && window.htmx && !p.hasAttribute('data-answered')) htmx.trigger(p, 'htmx:abort');
    });

    // "…" menus (data-more > [data-more-toggle] + .rh-more__menu). Rule Health wires its own.
    // A menu opens below its ⋮. One that wouldn't fit there -- in the box that scrolls or clips it (a
    // system's or the Baselines page's grid), or the window -- floats over them by its ⋮ instead:
    // below if the window has room, else above. Like a floating filter dropdown, a scroll outside
    // it or a resize closes it.
    function sinkMoreMenu(menu) {
        menu.classList.remove('rh-more__menu--float');
        ['top', 'bottom', 'right', 'left'].forEach(function (k) { menu.style[k] = ''; });
    }
    // A menu hangs from its button's right edge. One that would then start under the sidebar, or off
    // the window's left (its button sits at the left of a narrow page), hangs from the left edge.
    function alignMoreMenu(menu, toggle) {
        var side = document.querySelector('.sidebar');
        var least = Math.max(4, side ? side.getBoundingClientRect().right + 4 : 4);
        if (menu.getBoundingClientRect().left >= least) return;
        menu.style.right = 'auto';
        menu.style.left = menu.classList.contains('rh-more__menu--float')
            ? Math.max(least, toggle.getBoundingClientRect().left) + 'px' : '0';
    }
    function placeMoreMenu(menu, toggle) {
        sinkMoreMenu(menu);
        var bottom = window.innerHeight;
        for (var p = menu.parentElement; p && p !== document.body; p = p.parentElement) {
            var oy = getComputedStyle(p).overflowY;
            if (oy === 'auto' || oy === 'scroll' || oy === 'hidden' || oy === 'clip') {
                bottom = Math.min(bottom, p.getBoundingClientRect().bottom);
                break;
            }
        }
        var m = menu.getBoundingClientRect();
        if (m.bottom <= bottom) { alignMoreMenu(menu, toggle); return; }
        var t = toggle.getBoundingClientRect(), gap = 4;
        menu.classList.add('rh-more__menu--float');
        menu.style.right = (window.innerWidth - t.right) + 'px';
        if (window.innerHeight - t.bottom - gap >= m.height || window.innerHeight - t.bottom >= t.top) {
            menu.style.top = (t.bottom + gap) + 'px';
        } else {
            menu.style.top = 'auto';
            menu.style.bottom = (window.innerHeight - t.top + gap) + 'px';
        }
        alignMoreMenu(menu, toggle);
    }
    function closeFloatingMore(e) {
        var open = document.querySelector('.rh-more__menu--float:not([hidden])');
        if (open && !(e.target && e.target.nodeType === 1 && open.contains(e.target))) closeMoreMenus(null);
    }
    document.addEventListener('scroll', closeFloatingMore, true);
    window.addEventListener('resize', closeFloatingMore);
    function closeMoreMenus(except) {
        document.querySelectorAll('[data-more] .rh-more__menu:not([hidden])').forEach(function(m) {
            if (m === except) return;
            m.hidden = true;
            sinkMoreMenu(m);
            showSectionsPanel(m, false);
            var t = m.parentElement.querySelector('[data-more-toggle]');
            if (t) t.setAttribute('aria-expanded', 'false');
        });
    }
    document.addEventListener('click', function(e) {
        var toggle = e.target.closest && e.target.closest('[data-more-toggle]');
        if (toggle) {
            var menu = toggle.parentElement.querySelector('.rh-more__menu');
            closeMoreMenus(menu);
            menu.hidden = !menu.hidden;
            toggle.setAttribute('aria-expanded', menu.hidden ? 'false' : 'true');
            if (!menu.hidden) placeMoreMenu(menu, toggle);
            return;
        }
        // Picking an item, or clicking anywhere else, closes any open menu. Deferred so the item's
        // own htmx/onclick handler still sees it. A menu of checkboxes (data-keep-open), or a part
        // of one (the Sections panel), stays open while they are ticked.
        if (e.target.closest && e.target.closest('.rh-more__menu[data-keep-open], .rh-more__menu [data-keep-open]')) return;
        setTimeout(function() { closeMoreMenus(null); }, 0);
    });
    // Esc closes an open menu first; only the next Esc closes the window it is in.
    document.addEventListener('keydown', function(e) {
        if (e.key !== 'Escape' || !document.querySelector('[data-more] .rh-more__menu:not([hidden])')) return;
        e.preventDefault();
        e.stopPropagation();
        closeMoreMenus(null);
    }, true);

    // The rule modal can stay open while the grid behind it fully reloads (recording a search
    // time, a sync, a validation all trigger refreshRules) — re-sync the prev/next buttons'
    // disabled state once the new list is in the DOM, or a stale "disabled" from before the
    // reload blocks the click handler even after ruleNavItems() can find the new list.
    document.addEventListener('htmx:afterSwap', function(e) {
        var target = e.detail && e.detail.target;
        if (target && target.id === 'rules-grid' && ruleModalOverlay()) updateRuleNavButtons();
    });

    // An edit swapped into a collapsed section (Update from its "…" menu) opens it, without changing
    // the remembered fold, so the form is never loaded out of sight. Content a section loads by
    // itself (Sigma rules' suggestions) leaves it as it was.
    document.addEventListener('htmx:afterSwap', function(e) {
        var target = e.detail && e.detail.target;
        var elt = e.detail && e.detail.requestConfig && e.detail.requestConfig.elt;
        if (!elt || !elt.closest || !elt.closest('.rh-more__menu')) return;
        var panel = target && target.closest && target.closest('.rule-modal .rm-panel.is-collapsed[data-fold]');
        if (panel) setPanelCollapsed(panel, false);
    });

    // Restore everything when a modal is swapped in
    document.addEventListener('htmx:afterSwap', function(e) {
        var target = e.detail && e.detail.target;
        if (!target || target.id !== 'modal-container') return;
        // A window opened afresh (not swapped in place of an open one) starts with Move sections off.
        if (!target.classList.contains('rm-swap-quiet')) windowArrangingKey = null;
        var modal = target.querySelector('.rule-modal[data-rule-dom-id]');
        if (!modal) return;
        modal.querySelectorAll('.rm-panel[data-fold]').forEach(restorePanel);
        applyWindowLayout(modal);
        updateRuleNavButtons();
        var closeBtn = modal.querySelector('[data-rm-close]');
        if (closeBtn) closeBtn.focus({ preventScroll: true });
    });

    // Keep summary link navigation and card expansion separate across list/detail accordions.
    document.addEventListener('pointerdown', function(event) {
        var link = event.target.closest('details > summary a[href]');
        if (!link) return;
        event.stopPropagation();
    }, true);

    document.addEventListener('click', function(event) {
        var link = event.target.closest('details > summary a[href]');
        if (!link) return;

        event.preventDefault();
        event.stopPropagation();

        if (event.metaKey || event.ctrlKey || event.shiftKey || link.target === '_blank' || event.button === 1) {
            window.open(link.href, link.target || '_blank', 'noopener');
            return;
        }
        window.location.assign(link.href);
    }, true);

    /**
     * Execute page-specific initializers
     */
    function executePageInitializers() {
        // Page scripts (app/static/js/pages/*.js) start themselves through TIDE.page (actions.js).
        // Re-highlight any code blocks (Prism.js)
        if (typeof Prism !== 'undefined') {
            setTimeout(function() { Prism.highlightAll(); }, 100);
        }
        window.initTechniqueSlidePanel(document);
        
        document.dispatchEvent(new CustomEvent('tide:pageReady'));
    }

    // ========================================
    // DOM-DEPENDENT INITIALIZATION
    // This runs after the DOM is ready
    // ========================================

    function initializeApp() {
        if (!document.body) {
            console.error('initializeApp called but document.body is null');
            return;
        }

        // Configure HTMX before any requests
        // Use document instead of document.body so listeners persist across HTMX swaps
        document.addEventListener('htmx:configRequest', function(event) {
            const csrfToken = document.querySelector('meta[name="csrf-token"]');
            if (csrfToken) {
                event.detail.headers['X-CSRF-Token'] = csrfToken.content;
            }
        });

        // Stale page / network errors: a lost connection says so; a 401 or 403 that slipped
        // through without HX-Redirect goes to sign-in; any other failure says why, with its code.
        document.addEventListener('htmx:sendError', function() {
            showToast(TIDE.UNREACHABLE, 'error');
        });
        document.addEventListener('htmx:responseError', function(evt) {
            var xhr = evt.detail.xhr, status = xhr ? xhr.status : 0;
            if (status === 401 || status === 403) window.location.href = '/login';
            else showToast(TIDE.failureText(status, xhr && function (h) { return xhr.getResponseHeader(h); },
                                            xhr && xhr.responseText), 'error');
        });

        // Handle HTMX request timeout
        document.addEventListener('htmx:timeout', function(event) {
            showToast('TIDE took too long to answer. Try again.', 'error');
        });

        // After HTMX swaps content (page navigation or partial updates)
        document.addEventListener('htmx:afterSettle', function(event) {
            const target = event.detail.target;
            
            // For full page loads (body or main content area)
            if (target === document.body || 
                target.classList.contains('main-content') ||
                target.tagName === 'MAIN') {
                initializePage();
                executePageInitializers();
            }
            
            // Re-highlight any code blocks (Prism.js)
            if (typeof Prism !== 'undefined') {
                setTimeout(function() { Prism.highlightAll(); }, 50);
            }
        });

        // Also listen for htmx:load
        document.addEventListener('htmx:load', function(event) {
            if (event.detail.elt) {
                window.initTechniqueSlidePanel(event.detail.elt);
                window.tideInitInfiniteScroll(event.detail.elt);
            }
            if (typeof Prism !== 'undefined' && event.detail.elt) {
                setTimeout(function() {
                    Prism.highlightAllUnder(event.detail.elt);
                }, 50);
            }
        });

        // Listen for custom toast events
        document.addEventListener('showToast', function(event) {
            showToast(event.detail.message, event.detail.type);
        });

        // Show loading indicator during HTMX requests
        document.addEventListener('htmx:beforeRequest', function(event) {
            if (event.detail.boosted) {
                document.body.classList.add('htmx-request');
            }
        });

        document.addEventListener('htmx:afterRequest', function(event) {
            document.body.classList.remove('htmx-request');
        });

        // Handle browser back/forward navigation with bfcache
        window.addEventListener('pageshow', function(event) {
            if (event.persisted) {
                initializePage();
                executePageInitializers();
            }
        });

        // Initialize the page
        initializePage();
        
        // Mark as initialized
        TIDE.initialized = true;
        console.debug('TIDE app initialized successfully');
    }

    // ========================================
    // START INITIALIZATION
    // ========================================

    // Wait for DOM to be ready before initializing app
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initializeApp);
    } else {
        // DOM is already ready
        initializeApp();
    }


    // Management > client > Rule scoring: live total of the points allocated (delegated, so it survives htmx swaps).
    document.addEventListener('input', function (e) {
        var input = e.target;
        if (!input.matches || !input.matches('[data-scoring-weight]')) return;
        var form = input.closest('[data-scoring-form]');
        var total = 0;
        form.querySelectorAll('[data-scoring-weight]').forEach(function (el) { total += parseInt(el.value, 10) || 0; });
        var out = form.querySelector('[data-scoring-total]');
        if (out) out.textContent = total;
    });

    // A TIDE-themed stand-in for window.confirm(), for the rule window's actions that change a
    // SIEM. The native dialog is unstyled, unreadable on a long message, and gives no room to
    // mark the destructive choice as destructive. Returns a Promise<boolean>. It appends to
    // #modal-container, so it stacks above whatever modal asked for it (Compare, the edit form).
    window.tideConfirm = function (opts) {
        return new Promise(function (resolve) {
            var host = document.getElementById('modal-container');
            if (!host) { resolve(window.confirm(opts.body || opts.title || 'Are you sure?')); return; }
            var overlay = document.createElement('div');
            overlay.className = 'modal-overlay modal-overlay--confirm';
            overlay.setAttribute('data-tide-confirm', '');
            var danger = opts.danger !== false;
            overlay.innerHTML =
                '<div name="Confirm Modal" class="modal-content modal-sm" role="alertdialog" aria-modal="true" data-stop-click>' +
                '<h2 class="modal-section-title">' + (opts.title || 'Are you sure?') + '</h2>' +
                '<div class="text-secondary mb-md" data-confirm-body>' + (opts.body || '') + '</div>' +
                '<div class="modal-actions">' +
                '<button name="Cancel" type="button" class="btn btn-secondary" data-confirm-cancel>' + (opts.cancelLabel || 'Cancel') + '</button>' +
                '<button name="Confirm" type="button" class="btn ' + (danger ? 'btn-danger' : 'btn-primary') + '" data-confirm-go>' +
                (opts.confirmLabel || 'Confirm') + '</button>' +
                '</div></div>';
            var done = function (answer) {
                document.removeEventListener('keydown', onKey, true);
                overlay.remove();
                resolve(answer);
            };
            var onKey = function (e) { if (e.key === 'Escape') { e.stopPropagation(); done(false); } };
            document.addEventListener('keydown', onKey, true);
            overlay.onclick = function (e) { if (e.target === overlay) done(false); };
            overlay.querySelector('[data-confirm-cancel]').onclick = function () { done(false); };
            overlay.querySelector('[data-confirm-go]').onclick = function () { done(true); };
            host.appendChild(overlay);
            overlay.querySelector('[data-confirm-cancel]').focus();
        });
    };

    // hx-confirm renders the browser's own dialog; route it through tideConfirm instead so every
    // confirmation in the app looks like the app. htmx issues the request itself once we say yes.
    // hx-confirm asks in TIDE's own dialog. data-confirm-when (a selector inside the element) asks
    // only when it matches, such as a ticked box; data-confirm-title / -label name the dialog and button.
    document.addEventListener('htmx:confirm', function (e) {
        if (!e.detail.question) return;
        e.preventDefault();
        var elt = e.detail.elt;
        var when = elt && elt.getAttribute && elt.getAttribute('data-confirm-when');
        if (when && !elt.querySelector(when)) { e.detail.issueRequest(true); return; }
        window.tideConfirm({
            title: (elt && elt.getAttribute('data-confirm-title')) || 'Confirm',
            body: e.detail.question,
            confirmLabel: (elt && elt.getAttribute('data-confirm-label')) || 'Continue',
            danger: /delete|remove|permanent/i.test(e.detail.question),
        }).then(function (ok) { if (ok) e.detail.issueRequest(true); });
    });

    // Rule modal > Actions > Move: confirm dialog, then POST to the promotion API.
    // Copying (delete_source off) keeps the source live and links the two rows; ticking it
    // is a true move (today's promote/demote), same one action either way.
    function escapeHtml(text) {
        var div = document.createElement('div');
        div.textContent = text == null ? '' : String(text);
        return div.innerHTML.replace(/"/g, '&quot;');
    }

    // POST a Move (the Move dialog, the conflict dialog's choices): the response's HTML, whether it
    // worked, the rule window to show after it, and whether it is the conflict dialog instead.
    function tidePostMove(ruleId, siemId, space, params) {
        var url = '/api/promotion/' + encodeURIComponent(ruleId) + '/move?siem_id=' + encodeURIComponent(siemId) + '&space=' + encodeURIComponent(space);
        return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(params).toString() })
            .then(function (r) {
                return r.text().then(function (html) {
                    return { ok: r.ok, html: html, show: window.tideRuleWindowFrom(r), conflict: r.headers.get('X-Tide-Move-Conflict') === '1' };
                });
            });
    }
    // The rule window stays open (#62) -- on the moved copy, or on this rule after a copy -- and the
    // list behind refreshes where it is, instead of reloading the page.
    function tideMoveDone(res) {
        var toasts = document.getElementById('toast-container');
        if (toasts) toasts.insertAdjacentHTML('beforeend', res.html);
        if (window.htmx) htmx.trigger(document.body, 'refreshRules');
        window.tideShowRuleAfterAction(res.show);
    }
    // A choice in the conflict dialog (components/move_conflict.html): the same Move, with a resolution.
    window.tideMoveResolve = function (btn) {
        var root = btn.closest('[data-move-conflict]');
        var err = root.querySelector('[data-move-conflict-error]');
        var label = btn.innerHTML;
        btn.disabled = true;
        btn.textContent = 'Working…';
        err.hidden = true;
        tidePostMove(root.dataset.ruleId, root.dataset.siemId, root.dataset.space, {
            target_scope: root.dataset.targetScope, delete_source: root.dataset.deleteSource,
            validation: root.dataset.validation, resolution: btn.dataset.resolution,
        }).then(function (res) {
            if (res.ok) { tideMoveDone(res); return; }
            var tmp = document.createElement('div');
            tmp.innerHTML = res.html;
            err.textContent = (tmp.textContent || '').trim() || 'That could not be done.';
            err.hidden = false;
            btn.disabled = false;
            btn.innerHTML = label;
        }).catch(function (e) {
            err.textContent = TIDE.UNREACHABLE;
            err.hidden = false;
            btn.disabled = false;
            btn.innerHTML = label;
        });
    };

    window.showMoveDialog = function (ruleId, ruleName, siemId, space, deleteSourceDefault, targets) {
        var host = document.getElementById('modal-container');
        if (!host) return;
        var overlay = document.createElement('div');
        overlay.className = 'modal-overlay';
        overlay.onclick = function (e) { if (e.target === overlay) overlay.remove(); };
        var options = (targets || []).map(function (t) {
            return '<option value="' + escapeHtml(t.siem_id + '|' + t.space) + '">' + escapeHtml(t.name || t.label) + '</option>';
        }).join('');
        overlay.innerHTML =
            '<div name="Move Rule Modal" class="modal-content modal-md" data-stop-click>' +
            '<h2 class="modal-section-title">Move rule</h2>' +
            '<p class="text-secondary mb-md">Move <strong>' + escapeHtml(ruleName) + '</strong> to another linked destination.</p>' +
            '<label class="form-label">Target</label>' +
            '<select name="target_scope" class="form-input mb-md" data-move-target>' + options + '</select>' +
            '<label class="flex items-center gap-sm mb-xs">' +
            '<input type="checkbox" name="delete_source"' + (deleteSourceDefault ? ' checked' : '') + ' data-move-delete> Delete source after move</label>' +
            '<p class="text-muted mb-md fs-sm">Unticked, this is a copy: the source stays live and the two rows are linked (see the Linked panel).</p>' +
            '<div class="inline-error mb-md" data-move-error hidden></div>' +
            '<div class="modal-actions">' +
            '<button name="Cancel" type="button" class="btn btn-secondary" data-move-cancel>Cancel</button>' +
            '<button name="Move" type="button" class="btn btn-primary" data-move-go>Move</button>' +
            '</div></div>';
        overlay.querySelector('[data-move-cancel]').onclick = function () { overlay.remove(); };
        var err = overlay.querySelector('[data-move-error]');
        // A refused move is the common case worth designing for (moving onto a destination that
        // already holds this rule id is refused so it can't silently overwrite), and its message
        // explains what to do instead. It belongs next to the target picker the user has to
        // change, not in a toast behind this dialog — which is where it used to go.
        var showError = function (text) {
            err.textContent = text;
            err.hidden = false;
            err.scrollIntoView({ block: 'nearest' });
        };
        var go = overlay.querySelector('[data-move-go]');
        go.onclick = function () {
            var target = overlay.querySelector('[data-move-target]').value;
            if (!target) return;
            err.hidden = true;
            go.disabled = true;
            go.textContent = 'Moving…';
            tidePostMove(ruleId, siemId, space, {
                target_scope: target,
                delete_source: overlay.querySelector('[data-move-delete]').checked ? 'true' : 'false',
            })
                .then(function (res) {
                    if (res.ok) {
                        overlay.remove();
                        tideMoveDone(res);
                    } else if (res.conflict) {
                        // The target already holds this rule id: the conflict dialog takes over.
                        overlay.remove();
                        host.innerHTML = res.html;
                        if (window.htmx) htmx.process(host);
                    } else {
                        // The body is the server's toast markup; read its text so the reason
                        // shows in the dialog rather than behind it.
                        var tmp = document.createElement('div');
                        tmp.innerHTML = res.html;
                        showError((tmp.textContent || '').trim() || 'The move could not be completed.');
                        go.disabled = false;
                        go.textContent = 'Move';
                    }
                })
                .catch(function (e) {
                    go.disabled = false;
                    go.textContent = 'Move';
                    showError(TIDE.UNREACHABLE);
                });
        };
        host.appendChild(overlay);
    };

    // Delete (rule window). Deleting from TIDE alone needs no second confirm: if the rule still
    // exists in Elastic the next sync brings it straight back, so nothing is lost. Ticking "also
    // delete from Elastic" is the irreversible part, and only that asks again. A deprecated rule
    // is already gone from Elastic, so it gets no Elastic option at all.
    window.showDeleteRuleDialog = function (ruleId, ruleName, siemId, space, destName, deprecated) {
        var host = document.getElementById('modal-container');
        if (!host) return;
        var esc = function (s) { var d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML; };
        var dest = destName || space;
        var overlay = document.createElement('div');
        overlay.className = 'modal-overlay';
        overlay.onclick = function (e) { if (e.target === overlay) overlay.remove(); };
        overlay.innerHTML =
            '<div name="Delete Rule Modal" class="modal-content modal-md" data-stop-click>' +
            '<h2 class="modal-section-title">Delete rule</h2>' +
            '<p class="text-secondary mb-md">Remove <strong>' + esc(ruleName) + '</strong> from TIDE.' +
            (deprecated ? '' : ' If it is still in Elastic, the next sync brings it back unless you delete it there too.') + '</p>' +
            (deprecated ? '' :
                '<label style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.5rem;">' +
                '<input type="checkbox" data-delete-elastic> Also delete it from Elastic (' + esc(dest) + ')</label>') +
            '<label class="flex items-center gap-sm mb-xs">' +
            '<input type="checkbox" checked data-delete-links> Also remove any links to this rule</label>' +
            '<p class="inline-error" data-delete-error hidden></p>' +
            '<div class="modal-actions">' +
            '<button name="Cancel" type="button" class="btn btn-secondary" data-delete-cancel>Cancel</button>' +
            '<button name="Delete" type="button" class="btn btn-danger" data-delete-go>Delete</button>' +
            '</div></div>';
        overlay.querySelector('[data-delete-cancel]').onclick = function () { overlay.remove(); };
        var err = overlay.querySelector('[data-delete-error]');
        var go = overlay.querySelector('[data-delete-go]');
        var reset = function () { go.disabled = false; go.textContent = 'Delete'; };
        var run = function (fromElastic, removeLinks) {
            go.disabled = true;
            go.textContent = 'Deleting…';
            err.hidden = true;
            var url = '/api/rules/' + encodeURIComponent(ruleId) + '?siem_id=' + encodeURIComponent(siemId) +
                      '&space=' + encodeURIComponent(space) + '&remove_links=' + (removeLinks ? 'true' : 'false') +
                      '&from_elastic=' + (fromElastic ? 'true' : 'false');
            fetch(url, { method: 'DELETE' })
                .then(function (r) { return r.text().then(function (t) { return { ok: r.ok, text: t }; }); })
                .then(function (res) {
                    if (res.ok) {
                        document.querySelectorAll('#modal-container .modal-overlay').forEach(function (o) { o.remove(); });
                        if (typeof showToast === 'function') {
                            showToast(fromElastic ? 'Rule deleted from Elastic and TIDE.' : 'Rule deleted from TIDE.', 'success');
                        }
                        if (window.htmx) htmx.trigger(document.body, 'refreshRules');
                        return;
                    }
                    // Say why next to the button, not in a toast behind this dialog.
                    var tmp = document.createElement('div');
                    tmp.innerHTML = res.text;
                    err.textContent = (tmp.textContent || '').trim() || 'The rule could not be deleted.';
                    err.hidden = false;
                    reset();
                })
                .catch(function (e) {
                    err.textContent = TIDE.UNREACHABLE;
                    err.hidden = false;
                    reset();
                });
        };
        go.onclick = function () {
            var elasticBox = overlay.querySelector('[data-delete-elastic]');
            var fromElastic = !!(elasticBox && elasticBox.checked);
            var removeLinks = overlay.querySelector('[data-delete-links]').checked;
            if (!fromElastic) { run(false, removeLinks); return; }
            window.tideConfirm({
                title: 'Delete from Elastic',
                body: '<p class="mb-md"><strong>' + esc(ruleName) + '</strong> is permanently deleted from ' +
                      '<strong>' + esc(dest) + '</strong> in Elastic, and from TIDE.</p>' +
                      '<p class="inline-error">This cannot be undone. The rule stops alerting immediately.</p>',
                confirmLabel: 'Delete from Elastic',
                danger: true,
            }).then(function (ok) { if (ok) run(true, removeLinks); });
        };
        host.appendChild(overlay);
    };

    // Add-link search results (rule_modal.html): clicking a match fills the name box with the
    // exact name (so the exact-match lookup on submit succeeds) and closes the dropdown.
    // Add link: a picked suggestion is linked by its rule id (names repeat within a destination).
    window.tidePickLinkTarget = function (btn) {
        var form = btn.closest('form');
        var results = btn.closest('.rm-add-link__results');
        if (form) {
            form.target_name.value = btn.dataset.name;
            form.target_rule_id.value = btn.dataset.ruleId || '';
        }
        if (results) results.innerHTML = '';
    };
    // A pick belongs to the destination it was found in.
    window.tideClearLinkTarget = function (form) {
        form.target_rule_id.value = '';
        var results = form.querySelector('.rm-add-link__results');
        if (results) results.innerHTML = '';
    };
    document.addEventListener('click', function (e) {
        document.querySelectorAll('.rm-add-link__results').forEach(function (r) {
            if (!r.contains(e.target) && e.target.name !== 'target_name') r.innerHTML = '';
        });
    });
    // Tabbing out of the name box (not into its suggestions) closes them. Deferred, so a click on a
    // suggestion lands first (Safari doesn't focus a clicked button).
    document.addEventListener('focusout', function (e) {
        if (e.target.name !== 'target_name' || !e.target.closest('.rm-add-link')) return;
        var results = e.target.closest('.rm-add-link').querySelector('.rm-add-link__results');
        setTimeout(function () {
            if (results && !results.contains(document.activeElement)) results.innerHTML = '';
        }, 200);
    });

    // Merge button (rule_migration_diff.html): its data-action (pages/shell.js, `merge`) calls this,
    // so it works however the comparison reached the page, including tideSwitchCompareTarget's
    // innerHTML below. Never an inline handler or <script>: the Content-Security-Policy refuses both.
    window.tideMergeLinked = function (root) {
        var direction = (document.querySelector('input[name="rm-merge-direction"]:checked') || {}).value || 'source_over_target';
        var deleteWhich = (document.querySelector('input[name="rm-merge-delete"]:checked') || {}).value || 'none';
        var sourceName = root.dataset.sourceName, targetName = root.dataset.targetName;
        var winner = direction === 'source_over_target' ? sourceName : targetName;
        var loser = direction === 'source_over_target' ? targetName : sourceName;
        var esc = function (s) { var d = document.createElement('div'); d.textContent = s; return d.innerHTML; };
        // Sections ticked in the comparison: all of them, none combined, copies the whole rule; else
        // only those, each combined as its items are ticked or its text edited.
        var boxes = Array.prototype.slice.call(document.querySelectorAll('input[name="rm-merge-section"]'));
        var picked = boxes.filter(function (b) { return b.checked; });
        var combined = window.tideMergeCombined(root.closest('.rd-root'));
        var sections = boxes.length && (picked.length < boxes.length || combined) ? picked.map(function (b) { return b.value; }) : null;
        if (sections && !sections.length && deleteWhich === 'none') {
            if (typeof showToast === 'function') showToast('Tick at least one section to merge.', 'error');
            return;
        }
        var body = sections
            ? '<p class="mb-md">' + (sections.length ? 'Only ' + picked.map(function (b) { return '<strong>' + esc(b.parentNode.textContent.trim()) + '</strong>'; }).join(', ') +
              ' of <strong>' + esc(loser) + '</strong> will be replaced with <strong>' + esc(winner) + '</strong>\'s' +
              (combined ? ', or combined as you ticked or edited them' : '') + '. The rest stays as it is.'
              : 'Nothing is merged.') + '</p>'
            : '<p class="mb-md"><strong>' + esc(loser) + '</strong> will be overwritten with the content of <strong>' +
              esc(winner) + '</strong>. Its own enabled/disabled state is kept.</p>';
        var doomed = deleteWhich === 'source' ? sourceName : (deleteWhich === 'target' ? targetName : null);
        if (doomed) {
            body += '<p class="inline-error"><strong>' + esc(doomed) +
                    '</strong> is then permanently deleted — from its SIEM as well as TIDE. This cannot be undone.</p>';
        }
        window.tideConfirm({
            title: doomed ? 'Merge and delete' : 'Merge rules',
            body: body,
            confirmLabel: doomed ? 'Merge and delete' : 'Merge',
            danger: !!doomed,
        }).then(function (ok) { if (ok) tideRunMerge(root, direction, deleteWhich, sections); });
    };

    function tideRunMerge(root, direction, deleteWhich, sections) {
        root.disabled = true;
        root.textContent = 'Merging…';
        var qs = 'siem_id=' + encodeURIComponent(root.dataset.siemId) + '&space=' + encodeURIComponent(root.dataset.space) +
                 '&target_rule_id=' + encodeURIComponent(root.dataset.targetRuleId) +
                 '&target_siem_id=' + encodeURIComponent(root.dataset.targetSiemId) +
                 '&target_space=' + encodeURIComponent(root.dataset.targetSpace);
        var body = new URLSearchParams({ direction: direction, delete_which: deleteWhich });
        if (sections) {
            body.append('by_section', '1');
            sections.forEach(function (s) { body.append('section', s); });
            // How each ticked section is combined (rule_diff.posted_merges): what a section unticked has is disabled.
            var scope = root.closest('.rd-root') || document;
            scope.querySelectorAll('input[name="merge-items"]:not(:disabled), input[data-merge-item]:checked:not(:disabled), ' +
                                   'textarea[data-merge-text]:not(:disabled)').forEach(function (el) { body.append(el.name, el.value); });
        }
        fetch('/api/promotion/' + encodeURIComponent(root.dataset.ruleId) + '/merge?' + qs, {
            method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body.toString(),
        })
            .then(function (r) { return r.text().then(function (html) { return { ok: r.ok, html: html, show: window.tideRuleWindowFrom(r) }; }); })
            .then(function (res) {
                if (res.ok && res.show) {
                    // The window reopens on the copy that received the merge (#62), in the same place in
                    // prev / next; the result shows as a toast.
                    var toasts = document.getElementById('toast-container');
                    if (toasts) toasts.insertAdjacentHTML('beforeend', res.html);
                    if (window.htmx) htmx.trigger(document.body, 'refreshRules');
                    window.tideShowRuleAfterAction(res.show);
                    return;
                }
                var host = document.getElementById('modal-container');
                if (host) host.innerHTML = res.html;
                if (window.htmx && host) htmx.process(host);
                if (res.ok && window.htmx) htmx.trigger(document.body, 'refreshRules');
            })
            .catch(function (err) {
                root.disabled = false;
                root.textContent = 'Merge';
                if (typeof showToast === 'function') showToast(TIDE.UNREACHABLE, 'error');
            });
    }

    // Compare view's "Comparing against" dropdown (rule_migration_diff.html): re-fetches the
    // whole diff view against a different linked rule, without closing and reopening Compare.
    window.tideSwitchCompareTarget = function (ruleId, siemId, space, targetValue) {
        var parts = (targetValue || '').split('|');
        if (parts.length !== 3) return;
        var host = document.getElementById('modal-container');
        var url = '/api/promotion/' + encodeURIComponent(ruleId) + '/diff?siem_id=' + encodeURIComponent(siemId) +
                  '&space=' + encodeURIComponent(space) +
                  '&target_rule_id=' + encodeURIComponent(parts[0]) +
                  '&target_siem_id=' + encodeURIComponent(parts[1]) +
                  '&target_space=' + encodeURIComponent(parts[2]);
        fetch(url, { method: 'GET' })
            .then(function (r) { return r.text(); })
            .then(function (html) { if (host) { host.innerHTML = html; if (window.htmx) htmx.process(host); } })
            .catch(function (err) {
                if (typeof showToast === 'function') showToast(TIDE.UNREACHABLE, 'error');
            });
    };

    // Rule compare dialog: inline / side-by-side layout, remembered per browser.
    function applyDiffView(root) {
        var view = 'inline';
        try { view = localStorage.getItem('tide.diffView') || 'inline'; } catch (_) { /* default */ }
        root.setAttribute('data-view', view === 'side' ? 'side' : 'inline');
    }
    document.addEventListener('htmx:load', function (e) {
        var roots = e.target && e.target.querySelectorAll ? Array.prototype.slice.call(e.target.querySelectorAll('.rd-root')) : [];
        if (e.target && e.target.matches && e.target.matches('.rd-root')) roots.push(e.target);
        roots.forEach(applyDiffView);
    });
    document.addEventListener('click', function (e) {
        var btn = e.target.closest && e.target.closest('[data-rd-view]');
        if (!btn) return;
        var root = btn.closest('.rd-root');
        if (!root) return;
        root.setAttribute('data-view', btn.getAttribute('data-rd-view'));
        try { localStorage.setItem('tide.diffView', btn.getAttribute('data-rd-view')); } catch (_) { /* ignore */ }
    }, true); // capture: the dialog stops click propagation, so a bubbling listener never sees it

    // Combining a section (macros/rule_diff.html): a list's items ticked one by one, a text edited in
    // place. ``data-donor`` on .rd-fields is the side taken: its items start ticked and its text fills
    // the box. A section unticked sends none of it.
    function donorText(editor) {
        var fields = editor.closest('.rd-fields');
        return (editor.getAttribute('data-' + (fields ? fields.dataset.donor : 'new')) || '').replace(/\r\n/g, '\n');
    }
    function setEditor(editor, open) {
        var box = editor.querySelector('.rd-edit__box'), text = editor.querySelector('[data-merge-text]');
        var edit = editor.querySelector('[data-merge-edit]');
        box.hidden = !open;
        edit.hidden = open;
        text.disabled = !open;
        if (!open) { text.value = donorText(editor); delete editor.dataset.touched; }
    }
    document.addEventListener('click', function (e) {
        var btn = e.target.closest && e.target.closest('[data-merge-edit], [data-merge-discard]');
        if (!btn) return;
        var editor = btn.closest('[data-merge-editor]');
        setEditor(editor, btn.hasAttribute('data-merge-edit'));
        if (btn.hasAttribute('data-merge-edit')) editor.querySelector('[data-merge-text]').focus();
    }, true);
    document.addEventListener('input', function (e) {
        var editor = e.target.matches && e.target.matches('[data-merge-text]') && e.target.closest('[data-merge-editor]');
        if (editor) editor.dataset.touched = '1';
    }, true);
    document.addEventListener('change', function (e) {
        var t = e.target;
        if (!t.matches) return;
        if (t.matches('[data-merge-item]')) {
            t.closest('[data-merge-pick]').dataset.touched = '1';
        } else if (t.matches('[data-merge-section]')) {
            // A rule type change: its rule type, query language and query are ticked together.
            var tied = t.hasAttribute('data-merge-together')
                ? t.closest('.rd-fields').querySelectorAll('[data-merge-together]') : [t];
            Array.prototype.forEach.call(tied, function (box) {
                box.checked = t.checked;
                var field = box.closest('.rd-field');
                field.classList.toggle('rd-field--off', !box.checked);
                field.querySelectorAll('[data-merge-pick] input, [data-merge-edit]').forEach(function (el) { el.disabled = !box.checked; });
                var editor = field.querySelector('[data-merge-editor]');
                if (editor) editor.querySelector('[data-merge-text]').disabled = !box.checked || editor.querySelector('.rd-edit__box').hidden;
            });
        } else if (t.matches('input[name="rm-merge-direction"]')) {
            // Compare's direction changes the side taken: what you haven't touched follows it.
            var root = t.closest('.rd-root'), fields = root && root.querySelector('.rd-fields');
            if (!fields) return;
            fields.dataset.donor = t.value === 'target_over_source' ? 'new' : 'old';
            fields.querySelectorAll('[data-merge-pick]:not([data-touched])').forEach(function (pick) {
                pick.querySelectorAll('[data-merge-item]').forEach(function (b) { b.checked = b.dataset.side === fields.dataset.donor; });
            });
            fields.querySelectorAll('[data-merge-editor]:not([data-touched])').forEach(function (editor) {
                editor.querySelector('[data-merge-text]').value = donorText(editor);
            });
        }
    }, true);
    // Whether a section is combined rather than taken whole: an item ticked other than the side
    // taken's, or a text edited to other than its.
    window.tideMergeCombined = function (scope) {
        var fields = scope && scope.querySelector('.rd-fields');
        if (!fields) return false;
        var items = Array.prototype.some.call(fields.querySelectorAll('[data-merge-item]:not(:disabled)'), function (b) {
            return b.checked !== (b.dataset.side === fields.dataset.donor);
        });
        return items || Array.prototype.some.call(fields.querySelectorAll('[data-merge-editor]'), function (editor) {
            var text = editor.querySelector('[data-merge-text]');
            return !text.disabled && text.value.replace(/\r\n/g, '\n') !== donorText(editor);
        });
    };

})();
