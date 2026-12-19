(function (finalUrl) {
  function visible(el) {
    var s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && Number(s.opacity) !== 0 && r.width > 0 && r.height > 0;
  }
  function text(s, n) { return String(s || '').replace(/\s+/g, ' ').trim().slice(0, n); }
  function items(selector, fn) {
    return Array.prototype.slice.call(document.querySelectorAll(selector), 0, 300)
      .filter(visible).slice(0, 60).map(fn);
  }
  function label(el) {
    return text(el.innerText || el.getAttribute('aria-label') || el.getAttribute('alt') ||
      (el.tagName === 'INPUT' && /^(submit|button|reset)$/i.test(el.type) ? el.value : ''), 180);
  }
  // Read descriptive text only. Form control values are never collected.
  function fieldLabel(el) {
    var parts = [];
    function add(node) {
      if (!node || /^(INPUT|TEXTAREA|SELECT|OPTION|BUTTON|SCRIPT|STYLE)$/.test(node.tagName)) return;
      var walker = document.createTreeWalker(node, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
        acceptNode: function (child) {
          if (child.nodeType === 1 && /^(INPUT|TEXTAREA|SELECT|OPTION|BUTTON|SCRIPT|STYLE)$/.test(child.tagName))
            return NodeFilter.FILTER_REJECT;
          return child.nodeType === 3 ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP;
        }
      });
      var child, content = '', count = 0;
      while ((child = walker.nextNode()) && count++ < 80 && content.length < 180)
        content += ' ' + child.nodeValue.slice(0, 180);
      parts.push(text(content, 180));
    }
    var labelledBy = text(el.getAttribute('aria-labelledby'), 300).split(/\s+/);
    labelledBy.slice(0, 5).forEach(function (id) { if (id) add(document.getElementById(id)); });
    Array.prototype.slice.call(el.labels || [], 0, 5).forEach(add);
    parts.push(text(el.getAttribute('aria-label'), 180), text(el.getAttribute('placeholder'), 180));
    return text(parts.filter(Boolean).join(' '), 180);
  }
  function rect(el) {
    var r = el.getBoundingClientRect();
    return [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)];
  }
  // Resolve against the retrieved page, never the isolated WebView's synthetic origin.
  function url(raw, base, allowAppLinks) {
    if (typeof raw !== 'string' || raw.length > 2048 || /[\u0000-\u001f\u007f]/.test(raw)) return '';
    try {
      var u = new URL(raw, base);
      if (u.username || u.password) return '';
      if (u.protocol === 'https:' || u.protocol === 'http:' ||
          (allowAppLinks && (u.protocol === 'upi:' || u.protocol === 'whatsapp:'))) {
        return u.href.length <= 2048 ? u.href : '';
      }
    } catch (_) {}
    return '';
  }
  var pageUrl = url(finalUrl, undefined, false);
  var base = pageUrl;
  var baseElement = document.querySelector('base[href]');
  if (baseElement) base = url(baseElement.getAttribute('href'), pageUrl, false) || pageUrl;
  function action(raw) { return raw === null || raw.trim() === '' ? pageUrl : url(raw, base, false); }
  function submitType(el) {
    var t = (el.type || '').toLowerCase();
    return (el.tagName === 'BUTTON' && t === 'submit') ||
      (el.tagName === 'INPUT' && (t === 'submit' || t === 'image'));
  }
  function button(el) {
    var form = el.form;
    var override = el.getAttribute('formaction');
    var method = el.getAttribute('formmethod');
    return {
      label: label(el), type: text(el.type || el.getAttribute('role'), 30), rect: rect(el),
      formaction: form ? action(override === null ? form.getAttribute('action') : override) : '',
      formmethod: text(method === null ? (form && form.method) : method, 20).toLowerCase(),
      disabled: !!el.disabled
    };
  }
  var bodyText = text(document.body && document.body.innerText, 12000);
  // Sparse pages with scripts or a noscript notice may require rendering unavailable here.
  var dynamicShell = bodyText.length < 160 &&
    !!document.querySelector('script, noscript, [data-reactroot], #app:empty, #root:empty');
  return JSON.stringify({
    title: text(document.title, 300),
    text: bodyText,
    dynamicShell: dynamicShell,
    headings: items('h1,h2,h3', label),
    logos: items('img[alt],svg[aria-label]', label),
    links: items('a[href]', function (e) {
      return {label: label(e), href: url(e.getAttribute('href'), base, true), rect: rect(e)};
    }),
    buttons: items('button,[role=button],input[type=submit],input[type=button],input[type=image]', button),
    forms: Array.prototype.slice.call(document.forms, 0, 30).map(function (f) {
      var controls = Array.prototype.slice.call(f.elements, 0, 100);
      // Image submit controls are omitted by HTMLFormControlsCollection.
      var images = Array.prototype.slice.call(document.querySelectorAll('input[type=image]'), 0, 100)
        .filter(function (e) { return e.form === f; });
      return {
        action: action(f.getAttribute('action')),
        method: text(f.method, 20).toLowerCase(),
        submits: controls.concat(images).filter(submitType).slice(0, 40).map(button),
        fields: controls.filter(function (e) { return /^(INPUT|TEXTAREA|SELECT)$/.test(e.tagName) && !submitType(e); })
          .slice(0, 40).map(function (e) {
            return {type: text(e.getAttribute('type') || e.tagName, 30), name: text(e.getAttribute('name'), 100), autocomplete: text(e.getAttribute('autocomplete'), 60), label: fieldLabel(e),
              id: text(e.getAttribute('id'), 100), placeholder: text(e.getAttribute('placeholder'), 180)};
          })
      };
    })
  });
})
