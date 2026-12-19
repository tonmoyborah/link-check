// Dependency-free checks of URL and evidence handling with a minimal DOM fixture.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const source = fs.readFileSync(path.join(__dirname, '../../app/src/main/assets/extract.js'), 'utf8');
const rect = () => ({x: 0, y: 0, width: 20, height: 10});
function element(tag, attrs = {}, extra = {}) {
  return Object.assign({
    tagName: tag, type: attrs.type || (tag === 'BUTTON' ? 'submit' : ''),
    getAttribute: name => Object.hasOwn(attrs, name) ? attrs[name] : null,
    getBoundingClientRect: rect, innerText: ''
  }, extra);
}
const form = element('FORM', {action: 'submit'}, {method: 'post'});
const field = element('INPUT', {type: 'password', name: 'secret'}, {value: 'private'});
const submit = element('BUTTON', {formaction: '//collector.example/send', formmethod: 'get'}, {form, innerText: 'Send'});
form.elements = [field, submit];
const links = [
  element('A', {href: '../book?q=1#room'}, {innerText: 'Book'}),
  element('A', {href: '//other.example/path'}),
  element('A', {href: 'javascript:alert(1)'}),
  element('A', {href: 'https://user:pass@example.org/'}),
  element('A', {href: 'upi://pay?pa=merchant'})
];
const document = {
  title: 'Loading', body: {innerText: ''}, forms: [form],
  querySelector: selector => selector === 'base[href]' ? null : selector.includes('script') ? {} : null,
  querySelectorAll: selector => selector === 'a[href]' ? links :
    selector.startsWith('button,') ? [submit] : []
};
const context = {document, URL, getComputedStyle: () => ({display: 'block', visibility: 'visible', opacity: '1'})};
const extract = vm.runInNewContext(source, context);
const e = JSON.parse(extract('https://hotel.example/path/page'));
assert.equal(e.links[0].href, 'https://hotel.example/book?q=1#room');
assert.equal(e.links[1].href, 'https://other.example/path');
assert.equal(e.links[2].href, '');
assert.equal(e.links[3].href, '');
assert.equal(e.links[4].href, 'upi://pay?pa=merchant');
assert.equal(e.forms[0].action, 'https://hotel.example/path/submit');
assert.equal(e.forms[0].submits[0].formaction, 'https://collector.example/send');
assert.equal(e.forms[0].submits[0].formmethod, 'get');
assert.equal(e.dynamicShell, true);
assert(!JSON.stringify(e).includes('private'));
console.log('PASS extractor unit checks');
