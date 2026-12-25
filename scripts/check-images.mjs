// Run after the production build. Check every width descriptor against its file.
import { readFile, readdir } from 'node:fs/promises';
import { strict as assert } from 'node:assert';
import sharp from 'sharp';
import { parse } from 'parse5';

const checked = new Map();
let responsive = 0;
async function check(node, page) {
  if (node.tagName === 'img') {
    const attrs = Object.fromEntries(node.attrs.map(a => [a.name, a.value]));
    assert(!attrs['data-widths'], page + ': build hook did not run');
    if (attrs.fetchpriority === 'high') assert.notEqual(attrs.loading, 'lazy', page);
    if (attrs.srcset) {
      responsive++;
      let last = 0;
      for (const value of attrs.srcset.split(',')) {
        const [url, width] = value.trim().split(/\s+/);
        if (!checked.has(url)) {
          const meta = await sharp('dist' + url).metadata();
          checked.set(url, meta.width);
        }
        assert.equal(width, checked.get(url) + 'w', url);
        assert(checked.get(url) > last, page + ': invalid width order');
        last = checked.get(url);
      }
    }
  }
  for (const child of node.childNodes ?? []) await check(child, page);
}
for (const page of await readdir('dist', { recursive: true })) {
  if (page.endsWith('.html')) await check(parse(await readFile('dist/' + page, 'utf8')), page);
}
assert(responsive > 0, 'No responsive images found');
console.log(responsive + ' responsive images, ' + checked.size + ' distinct assets verified');
