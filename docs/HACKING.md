# Hacking on the documentation website

The docs site is Astro with Fumadocs. Pages are MDX files; routes and the sidebar come from those files, not from a route table.

## Run

All commands run in this directory (`docs/`). Node and `pnpm` are required.

```sh
pnpm install
pnpm dev    # local preview with live reload
pnpm build  # static build, output in dist/
pnpm preview
```

## Layout

| Path | What it holds |
|---|---|
| `content/docs/` | Page content (`.mdx`) and `meta.json` (sidebar order) |
| `src/pages/index.astro` | Landing page (`/`): renders `<Home>` with no body content |
| `src/pages/docs/[...slug].astro` | Renders every docs page by slug |
| `src/pages/[...path].ts` / `src/pages/api/search.ts` | Markdown (`/docs/$page.md`) and search endpoints |
| `src/components/home.tsx` | Landing shell (`Home`/`NotFound`): nav and footer only |
| `src/components/docs.tsx` | Docs page chrome (sidebar, TOC) |
| `src/components/mdx.tsx` | Global MDX components and the prose wrapper |
| `src/layouts/Layout.astro` | HTML shell, title/description meta, favicon |
| `src/lib/source.ts` / `src/content.config.ts` | Content collections (`docs`, `meta`) and the Fumadocs source loader |
| `src/lib/shared.ts` | Site name, routes (`/docs`), GitHub repo/branch |
| `src/styles/global.css` | Tailwind and theme styles |

Dependencies live in `package.json` and `pnpm-lock.yaml`. `astro.config.mjs` wires the Fumadocs integration (MDX components from `src/components/mdx.tsx`), React, and Tailwind.

## Pages

- Add a page by dropping an `.mdx` file into `content/docs/`. Its route is `/docs/$filename` (`index.mdx` is `/docs`). Add the filename stem to `meta.json` `pages` to place it in the sidebar; order in the array is sidebar order.
- Each page needs frontmatter with `title` and `description`. Quote the description if it contains a colon.
- Link between pages with absolute paths, e.g. `[Authentication](/docs/authentication)`. Relative links break once pages move.
- Keep publish syntax in sync: when `-p` syntax or semantics change, update `content/docs/publish.mdx` in the same change.

## MDX components

`Callout`, `Steps`/`Step`, and `Accordion`/`Accordions` come from `fumadocs-ui`. `Callout` and `Steps` are imported in the page (`import { Callout } from 'fumadocs-ui/components/callout'`). `Accordion` is registered globally in `src/components/mdx.tsx` instead of imported per page: a direct MDX import loses the Base UI accordion context during Astro prerendering and fails the build.

Bare `{`, `}`, and `<` in prose are MDX expressions or tags. Keep placeholders in code spans or fenced blocks, and escape a literal leading `[` at line start (for example `\[` in code listings).
