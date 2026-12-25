import { createHash } from 'node:crypto';
import { readFile, writeFile, readdir, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse, serializeOuter } from 'parse5';
import sharp from 'sharp';

// Only transform explicitly sized artwork. Keep original files for social cards,
// downloads and full-resolution evidence in articles.
export async function buildImages({ dir, logger }) {
  const root = fileURLToPath(dir);
  const cache = new Map();
  const folder = join(root, '_art');
  await mkdir(folder, { recursive: true });

  async function variants(src, widths) {
    const input = await readFile(join(root, src));
    const { width, pages } = await sharp(input).metadata();
    if (pages > 1) return [];
    const results = [];
    for (const size of new Set(widths.map(w => Math.min(width, w)))) {
      const bytes = await sharp(input).rotate().resize({ width: size })
        .webp({ quality: size < 320 ? 74 : 79 }).toBuffer();
      if (bytes.length >= input.length) {
        results.push({ url: src, width });
        break;
      }
      const name = createHash('sha256').update(bytes).digest('hex').slice(0, 16) + '.webp';
      await writeFile(join(folder, name), bytes);
      results.push({ url: '/_art/' + name, width: size });
    }
    return results;
  }

  function* images(node) {
    if (node.tagName === 'img') yield node;
    for (const child of node.childNodes ?? []) yield* images(child);
  }

  for (const file of await readdir(root, { recursive: true })) {
    if (!file.endsWith('.html')) continue;
    const path = join(root, file);
    const html = await readFile(path, 'utf8');
    const doc = parse(html, { sourceCodeLocationInfo: true });
    const parts = [];
    let cursor = 0;
    for (const node of images(doc)) {
      const attrs = Object.fromEntries(node.attrs.map(a => [a.name, a]));
      const widths = attrs['data-widths']?.value;
      const src = attrs.src?.value ?? '';
      const badge = src.startsWith('https://img.shields.io/');
      if (!widths && !badge) continue;
      if (badge && !attrs.loading) node.attrs.push({ name: 'loading', value: 'lazy' });
      node.attrs = node.attrs.filter(a => a.name !== 'data-widths');
      if (widths && !attrs.srcset && /^\/images\/[\w./-]+\.(png|jpe?g|webp)$/i.test(src) && !src.includes('..')) {
        const key = src + ':' + widths;
        if (!cache.has(key)) cache.set(key, await variants(src, widths.split(' ').map(Number)));
        const choices = cache.get(key);
        if (choices.length) {
          attrs.src.value = choices[Math.floor((choices.length - 1) / 2)].url;
          node.attrs.push({ name: 'srcset', value: choices.map(c => c.url + ' ' + c.width + 'w').join(', ') });
        }
      }
      if (!node.attrs.some(a => a.name === 'srcset')) {
        node.attrs = node.attrs.filter(a => a.name !== 'sizes');
      }
      // Leave scripts, preformatted code and the rest of Astro's output untouched.
      const { startOffset, endOffset } = node.sourceCodeLocation.startTag;
      parts.push(html.slice(cursor, startOffset), serializeOuter(node));
      cursor = endOffset;
    }
    if (cursor) await writeFile(path, parts.join('') + html.slice(cursor));
  }
  logger.info('Optimized ' + cache.size + ' image sets across both locales');
}
