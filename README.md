# FLIPPERMEN · Esteban Jiménez

[Español](https://mrflippermen.github.io/es/) · [English](https://mrflippermen.github.io/en/) · [Perfil](https://mrflippermen.github.io/es/about/) · [CyberFlippers](https://mrflippermen.github.io/es/cyberflipper/) · [Contacto](https://mrflippermen.github.io/es/contact/)

<a href="https://mrflippermen.github.io/es/about/#profile-results"><img src="public/images/emblems/flippermen-top13.webp" width="200" alt="FLIPPERMEN · Top 13 mundial en Hack The Box, diciembre de 2026"></a>

Soy Esteban Jiménez, capitán de CyberFlippers en Quito, Ecuador. Me especializo en **Red Team, Active Directory y pentesting de aplicaciones web y APIs**. He trabajado en seguridad para los sectores bancario y de telecomunicaciones.

En la UDLA diseño laboratorios CTF. Aquí publico notas de competición, referencias técnicas y experiencias de formación. Mi trabajo en Blue Team aporta la perspectiva de quienes investigan y corrigen los incidentes.

**English** · I lead CyberFlippers in Quito and specialize in Red Team assessments of Active Directory, web applications and APIs. This portfolio brings together my work in telecommunications and banking, CTF notes and teaching materials. Navigation is available in both languages. Some articles remain in Spanish.

## Hack The Box · Fortresses

<a href="https://mrflippermen.github.io/es/certs/htb-fortress-aws/"><img src="public/images/emblems/aws.webp" width="78" alt="AWS" title="AWS"></a>
<a href="https://mrflippermen.github.io/es/certs/htb-fortress-context/"><img src="public/images/emblems/context.webp" width="78" alt="Context" title="Context"></a>
<a href="https://mrflippermen.github.io/es/certs/htb-fortress-akerva/"><img src="public/images/emblems/akerva.webp" width="78" alt="Akerva" title="Akerva"></a>
<a href="https://mrflippermen.github.io/es/certs/htb-fortress-faraday/"><img src="public/images/emblems/faraday.webp" width="78" alt="Faraday" title="Faraday"></a>
<a href="https://mrflippermen.github.io/es/certs/htb-fortress-jet/"><img src="public/images/emblems/jet.webp" width="78" alt="Jet" title="Jet"></a>
<a href="https://mrflippermen.github.io/es/certs/htb-fortress-synacktiv/"><img src="public/images/emblems/synacktiv.webp" width="78" alt="Synacktiv" title="Synacktiv"></a>

Completé las seis Fortresses y seis [Pro Labs](https://mrflippermen.github.io/es/certs/#pro-labs). Los emblemas son ilustraciones propias de FLIPPERMEN. En diciembre de 2026 alcancé mi mejor posición en Hack The Box, el puesto 13 mundial. Mi formación para CAPE sigue en curso.

## Explorar el archivo

| Sección | Publicaciones en diciembre de 2026 | English |
| --- | --- | --- |
| [Writeups](https://mrflippermen.github.io/es/writeups/) | 40 informes de laboratorios y competencias | [Writeups](https://mrflippermen.github.io/en/writeups/) |
| [Wiki](https://mrflippermen.github.io/es/wiki/) | 34 referencias técnicas | [Wiki](https://mrflippermen.github.io/en/wiki/) |
| [Credenciales](https://mrflippermen.github.io/es/certs/) | 15 certificaciones y laboratorios completados | [Credentials](https://mrflippermen.github.io/en/certs/) |

## Desarrollo local

El sitio usa Astro 4, SCSS y colecciones Markdown validadas con Zod. Usa Node.js 20.19.6, la versión indicada en [`.nvmrc`](.nvmrc), y npm.

```bash
npm ci
npm run dev
```

Abre [localhost:4321/es/](http://localhost:4321/es/). Para revisar el resultado de producción, ejecuta `npm run build` y después `npm run preview`.

## Publicar y mantener el sitio

- Añade los artículos en [src/content](src/content/) siguiendo los [esquemas de las colecciones](src/content/config.ts). Las credenciales necesitan el campo `platform` para aparecer en el índice.
- Mantén las rutas en [src/pages](src/pages/) y las traducciones en [src/i18n](src/i18n/). Comprueba los títulos, descripciones y enlaces de ambos idiomas.
- Guarda las portadas WebP en [public/images/press](public/images/press/). Para la Wiki, registra el slug en [wikiArt.ts](src/components/wikiArt.ts). Mini Flipper, la tinta de imprenta y los emblemas forman parte de la identidad visual. Respeta la preferencia de movimiento reducido.
- Documenta alcance, fuentes, fechas y limitaciones. Publica únicamente material autorizado. Excluye datos personales de terceros, secretos, evidencias privadas y material de examen. Distingue los resultados históricos de la formación en curso.
- Antes de fusionar, revisa enlaces, navegación por teclado, móvil, imágenes, URL canónicas y [sitemap](https://mrflippermen.github.io/sitemap.xml). Conserva la atribución de terceros y publica solo métricas medidas.

[Portfolio quality](.github/workflows/portfolio-ci.yml) instala las dependencias desde el archivo de bloqueo, compila y comprueba ambas portadas. Al integrar cambios en `main`, [GitHub Actions](.github/workflows/deploy.yml) publica el sitio en GitHub Pages.

MIT © 2026 mrflippermen

## Imágenes adaptables

Durante `npm run build`, [la integración de imágenes](scripts/images.mjs) genera variantes WebP para las imágenes con `data-widths` y `sizes`. Por ejemplo, una miniatura de 84 píxeles puede usar `data-widths="84 168" sizes="84px"`. Los originales siguen disponibles para compartir y descargar. El servidor de desarrollo usa los originales.

Ejecuta `node scripts/check-images.mjs` después de compilar para verificar cada ancho declarado. Usa `npm run preview` para evaluar la descarga de las variantes de producción.

## Publicar en el [blog](https://mrflippermen.github.io/es/blog/)

Crea un archivo en `src/content/blog/es/mi-estudio.md`. Para añadir la traducción, usa el mismo nombre en `src/content/blog/en/`. Si falta una traducción, ambas rutas muestran el original con su idioma indicado. La portada del blog ordena los artículos por fecha y genera los filtros según el contenido.

```md
---
title: "Título del estudio"
description: "Pregunta que responde y alcance del artículo."
date: 2026-12-25
category: estudio
tags: [calidad, documentación]
draft: true
---

## Pregunta y alcance

## Método y condiciones de la prueba

## Resultados y evidencias anonimizadas

## Límites y conclusiones
```

Usa `estudio`, `prueba` o `guia` en la categoría. Cambia a `draft: false` para publicar. La fecha sirve para ordenar, no para programar. El repositorio es público, incluso los borradores son visibles en GitHub. Mantén fuera del repositorio informes privados, datos identificativos y material sin permiso de divulgación.

Ejecuta `npm ci` y `npm run build` para comprobar las páginas, enlaces internos e imágenes. Usa `npm run preview` para revisar la versión compilada.
