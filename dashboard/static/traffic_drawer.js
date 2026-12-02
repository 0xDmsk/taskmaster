// Recorded-traffic tables: click a .traffic-row (data-flow-id) to load the flow
// into #traffic-drawer. Used by the engagement Traffic page and the Proxy page.
(function() {
    var drawer = document.getElementById('traffic-drawer');
    if (!drawer) return;

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = text;
        return node;
    }
    function headers(title, list) {
        var box = el('div', 'traffic-part');
        box.appendChild(el('h4', null, title));
        box.appendChild(el('pre', 'traffic-pre', (list || []).map(function(h) { return h[0] + ': ' + h[1]; }).join('\n') || '(none)'));
        return box;
    }
    function body(title, b, truncated) {
        var box = el('div', 'traffic-part');
        box.appendChild(el('h4', null, title));
        var text = '(no body stored)';
        if (b && b.text !== undefined) text = b.text;
        else if (b && b.b64 !== undefined) text = '[binary, base64]\n' + b.b64;
        else if (b && b.missing) text = '(body file missing)';
        if (b && b.clipped) text += '\n… (clipped for display)';
        if (truncated) text += '\n… (truncated at capture)';
        box.appendChild(el('pre', 'traffic-pre', text));
        return box;
    }
    function show(flow) {
        drawer.replaceChildren();
        drawer.appendChild(el('h4', null, (flow.method || flow.capture) + ' ' + (flow.url || flow.host)));
        var meta = el('p', 'surface-ref', [flow.ts, 'status ' + (flow.status_code || '—'),
            (flow.duration_ms || 0) + ' ms', 'executor ' + (flow.executor_id || '—')].join(' · '));
        drawer.appendChild(meta);
        if (flow.error) drawer.appendChild(el('p', 'graph-flag', flow.error));
        drawer.appendChild(headers('Request headers', flow.request_headers));
        drawer.appendChild(body('Request body', flow.request_body, flow.request_truncated));
        drawer.appendChild(headers('Response headers', flow.response_headers));
        drawer.appendChild(body('Response body', flow.response_body, flow.response_truncated));
    }
    var selected = null;
    // Delegated, so rows swapped in later (the Proxy page's live refresh) work too.
    document.addEventListener('click', function(evt) {
        var row = evt.target.closest('.traffic-row');
        if (!row || evt.target.closest('a')) return;
        selected = row.dataset.flowId;
        markSelected();
        fetch('/api/traffic/' + encodeURIComponent(selected))
            .then(function(r) { return r.json(); })
            .then(show)
            .catch(function() { drawer.replaceChildren(el('p', 'graph-flag', 'Could not load this flow.')); });
    });
    function markSelected() {
        document.querySelectorAll('.traffic-row').forEach(function(r) {
            r.classList.toggle('selected', r.dataset.flowId === selected);
        });
    }
    document.addEventListener('htmx:afterSwap', markSelected);
})();
