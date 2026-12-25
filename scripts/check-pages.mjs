// Validate the built site, including links written inside Markdown.
import { readFile, readdir } from 'node:fs/promises';
import { strict as assert } from 'node:assert';
import { parse } from 'parse5';

const files = new Set(await readdir('dist', { recursive: true }));
const origin = 'https://mrflippermen.github.io';
const ids = new Map();
const refs = [];
for (const file of files) {
  if (!file.endsWith('.html')) continue;
  const page = '/' + file.replace(/index\.html$/, '');
  const anchors = new Set();
  ids.set(file, anchors);
  let headings = 0;
  function visit(node) {
    const attrs = Object.fromEntries((node.attrs ?? []).map(a => [a.name, a.value]));
    if (attrs.id) {
      assert(!anchors.has(attrs.id), page + ' duplicate #' + attrs.id);
      anchors.add(attrs.id);
    }
    if (node.tagName === 'h1') headings++;
    if (node.tagName === 'img') assert('alt' in attrs, page + ' missing alt');
    for (const link of [attrs.href, attrs.src, attrs.property === 'og:image' && attrs.content]) {
      if (!link) continue;
      const url = new URL(link, origin + page);
      if (url.origin === origin) refs.push({ page, url });
    }
    node.childNodes?.forEach(visit);
  }
  visit(parse(await readFile('dist/' + file, 'utf8')));
  if (page !== '/') assert.equal(headings, 1, page + ' expected one h1');
}
for (const { page, url } of refs) {
  const path = decodeURIComponent(url.pathname.slice(1));
  const index = path.replace(/\/?$/, '/') + 'index.html';
  const file = !path ? 'index.html' : files.has(index) ? index : path;
  assert(files.has(file), page + ' → ' + url.href);
  if (url.hash && ids.has(file)) {
    assert(ids.get(file).has(decodeURIComponent(url.hash.slice(1))), page + ' → ' + url.href);
  }
}
for (const locale of ['es', 'en']) assert(ids.has(locale + '/blog/index.html'));
console.log(ids.size + ' HTML files, ' + refs.length + ' internal references checked');
