import { getCollection } from 'astro:content';

export const categories = {
  estudio: { es: 'Estudio', en: 'Study' },
  prueba: { es: 'Prueba', en: 'Test' },
  guia: { es: 'Guía', en: 'Guide' },
};

export async function postsFor(lang: 'es' | 'en') {
  const posts = await getCollection('blog', ({ data }) => !data.draft);
  const localized = new Map<string, typeof posts[number]>();
  for (const post of posts) {
    const [locale, slug] = post.slug.split('/');
    if (!slug || !['es', 'en'].includes(locale) || post.slug !== locale + '/' + slug)
      throw new Error('Expected blog/{es,en}/slug.md: ' + post.id);
    if (locale === lang || !localized.has(slug)) localized.set(slug, post);
  }
  return Array.from(localized, ([slug, post]) => ({
    slug, post, locale: post.slug.split('/')[0],
    category: categories[post.data.category][lang],
    date: post.data.date.toISOString().slice(0, 10),
    displayDate: post.data.date.toLocaleDateString(lang, { dateStyle: 'long', timeZone: 'UTC' }),
  })).sort((a, b) => b.date.localeCompare(a.date));
}
