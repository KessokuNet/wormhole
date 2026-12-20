// Generate src/lib/og/tokens.ts from the built site CSS.
//
// Satori only understands inline style objects, so the OG hero
// cannot use Tailwind classes directly. This script reads the
// compiled stylesheet (the same cascade the landing page ships)
// plus the hero class lists in src/components/home.tsx, resolves
// the custom properties (.hero-title, .tty-cursor) and the
// utilities the hero uses, and writes numeric Satori styles.
//
// Run automatically by `pnpm build` (see "og:tokens" there and the
// import in src/pages/og.png.ts). Re-run manually after a build:
//
//   pnpm exec node scripts/og-tokens.mjs
//   pnpm exec node scripts/og-tokens.mjs --check   # fail if stale

import { readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const distCssDir = join(root, "dist", "_astro");
const homeTsx = join(root, "src", "components", "home.tsx");
const outFile = join(root, "src", "lib", "og", "tokens.ts");

const REM_PX = 16;

function fail(message) {
    throw new Error(`og-tokens: ${message}`);
}

function parseDeclarations(body) {
    const decls = new Map();
    for (const part of body.split(";")) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        const colon = trimmed.indexOf(":");
        if (colon === -1) continue;
        const prop = trimmed.slice(0, colon).trim();
        const value = trimmed.slice(colon + 1).trim();
        decls.set(prop, value);
    }
    return decls;
}

// All flat rules for a class selector, in source order, plus its
// `@media (min-width: 40rem)` (Tailwind `sm:`) override if present.
function classRules(css, className) {
    const selector = `.${className}`;
    const rules = [];
    let from = 0;
    for (;;) {
        const index = css.indexOf(selector + "{", from);
        if (index === -1) break;
        const start = index + selector.length + 1;
        const end = css.indexOf("}", start);
        if (end === -1) fail(`unterminated rule for ${selector}`);
        rules.push(parseDeclarations(css.slice(start, end)));
        from = end + 1;
    }
    // Include the sm: override: `@media (width>=40rem){.foo{...}}`.
    const mediaPattern = `@media (width>=40rem){${selector}{`;
    const mediaIndex = css.indexOf(mediaPattern);
    if (mediaIndex !== -1) {
        const start = mediaIndex + mediaPattern.length;
        const end = css.indexOf("}", start);
        if (end === -1) fail(`unterminated media rule for ${selector}`);
        rules.push(parseDeclarations(css.slice(start, end)));
    }
    return rules;
}

// Every custom property definition in source order. The theme
// tokens live under @theme / :root / .dark in the built CSS, so
// collect all of them and let later scopes win when requested.
function customProperties(css) {
    const props = new Map();
    // Values stop at the next declaration, rule close, or block
    // boundary so a trailing `}` cannot leak into a color token.
    for (const match of css.matchAll(/(--[\w-]+)\s*:\s*([^;{}]+);/g)) {
        props.set(match[1], match[2].trim());
    }
    return props;
}

function customProperty(css, name, { dark = false } = {}) {
    void dark;
    const value = customProperties(css).get(name);
    if (value === undefined) fail(`custom property ${name} not found`);
    return value;
}

function escapeRegExp(text) {
    return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function resolveVars(value, css, vars) {
    let current = value;
    for (let depth = 0; depth < 8; depth++) {
        const next = current.replace(
            /var\((--[\w-]+)(?:,([^)]*))?\)/g,
            (_m, name, fallback) => {
                if (vars.has(name)) return vars.get(name);
                let resolved;
                try {
                    resolved = customProperty(css, name, { dark: true });
                } catch {
                    if (fallback !== undefined) return fallback.trim();
                    throw new Error(
                        `og-tokens: unresolved var(${name}) in "${value}"`,
                    );
                }
                // Tailwind sets --tw-leading: initial in some rules;
                // that is not a usable value, so prefer the fallback.
                if (resolved === "initial" && fallback !== undefined)
                    return fallback.trim();
                vars.set(name, resolved);
                return resolved;
            },
        );
        if (next === current) return next;
        current = next;
    }
    return current;
}

function toPx(value, css, vars) {
    const resolved = resolveVars(value, css, vars).trim();
    const rem = resolved.match(/^(-?[\d.]+)rem$/);
    if (rem) return Number(rem[1]) * REM_PX;
    const px = resolved.match(/^(-?[\d.]+)px$/);
    if (px) return Number(px[1]);
    const num = resolved.match(/^(-?[\d.]+)$/);
    if (num) return Number(num[1]);
    fail(`cannot convert "${value}" (resolved "${resolved}") to px`);
}

function toEm(value, css, vars) {
    const resolved = resolveVars(value, css, vars).trim();
    // calc() spacing multiples, e.g. calc(var(--spacing) * 5).
    const calc = resolved.match(/calc\(([−-]??[\d.]+)rem \* ([\d.]+)\)/);
    if (calc) return Number(calc[1]) * Number(calc[2]);
    const calc2 = resolved.match(/calc\(([\d.]+)rem \* ([\d.]+)\)/);
    if (calc2) return Number(calc2[1]) * Number(calc2[2]);
    const rem = resolved.match(/^(-?[\d.]+)rem$/);
    if (rem) return Number(rem[1]);
    const em = resolved.match(/^(-?[\d.]+)em$/);
    if (em) return Number(em[1]);
    return Number(resolved);
}

function toNumber(value, css, vars) {
    return Number(resolveVars(value, css, vars).trim());
}

function mergedDecls(css, classNames) {
    const merged = new Map();
    for (const cls of classNames) {
        for (const rule of classRules(css, cls)) {
            for (const [prop, value] of rule) merged.set(prop, value);
        }
    }
    return merged;
}

function decl(merged, prop) {
    const value = merged.get(prop);
    if (value === undefined) fail(`expected declaration ${prop}`);
    return value;
}

async function main() {
    const files = (await readdir(distCssDir)).filter((f) => f.endsWith(".css"));
    if (files.length < 1)
        fail(`no CSS found in ${distCssDir}; run a build first`);
    let css = "";
    for (const file of files)
        css += await readFile(join(distCssDir, file), "utf8");

    const home = await readFile(homeTsx, "utf8");

    // The heading size is a Tailwind scale step. The hero uses
    // `.hero-title` (text-5xl, sm:text-6xl); the OG canvas is
    // desktop-sized, so take the sm: value. Satori still needs px.
    const heroDecls = mergedDecls(css, ["hero-title"]);
    const vars = new Map();
    const titleFontSize = toPx(decl(heroDecls, "font-size"), css, vars);
    // .hero-title sets an explicit numeric line-height before the
    // var()-based one; Satori needs the number, so prefer it.
    const titleLineHeight = /^-?[\d.]+$/.test(
        heroDecls.get("--tw-leading") ?? "",
    )
        ? Number(heroDecls.get("--tw-leading"))
        : toNumber(decl(heroDecls, "line-height"), css, vars);
    const titleFontWeight = Math.round(
        toNumber(decl(heroDecls, "font-weight"), css, vars),
    );
    const titleLetterSpacing = toEm(
        decl(heroDecls, "letter-spacing"),
        css,
        vars,
    );

    const subtitleDecls = mergedDecls(css, [
        "font-mono",
        "text-lg",
        "leading-relaxed",
    ]);
    const subtitleFontSize = toPx(decl(subtitleDecls, "font-size"), css, vars);
    const subtitleLineHeight = toNumber(
        decl(subtitleDecls, "line-height"),
        css,
        vars,
    );
    const subtitleMarginTop =
        toEm(decl(mergedDecls(css, ["mt-5"]), "margin-top"), css, vars) *
        REM_PX;

    const cursorDecls = mergedDecls(css, ["tty-cursor"]);
    const cursor = {
        widthEm: toEm(decl(cursorDecls, "width"), css, vars),
        heightEm: toEm(decl(cursorDecls, "height"), css, vars),
        marginLeftEm: toEm(decl(cursorDecls, "margin-left"), css, vars),
        marginRightEm: toEm(decl(cursorDecls, "margin-right"), css, vars),
    };

    const background = customProperty(css, "--color-fd-background", {
        dark: true,
    });
    const foreground = customProperty(css, "--color-fd-foreground", {
        dark: true,
    });
    // The muted color is scoped to .dark #nd-sidebar in neutral.css
    // and to .dark itself; the global token is the sidebar one, but
    // the hero text color comes from .text-fd-muted-foreground.
    const mutedAbbreviated = customProperty(
        css,
        "--color-fd-muted-foreground",
        {
            dark: true,
        },
    );
    const mutedForeground = mutedAbbreviated;

    // The subtitle copy lives in home.tsx; keep the OG text in sync.
    const subtitleMatch = home.match(/publish a port to literally anywhere\./);
    const subtitleText = subtitleMatch
        ? subtitleMatch[0]
        : "publish a port to literally anywhere.";

    const output = `// Generated by scripts/og-tokens.mjs from the built site CSS
// and src/components/home.tsx. Do not edit by hand; re-run
// \`pnpm build\` (or \`node scripts/og-tokens.mjs\` after a build).

export const OG_BACKGROUND = ${JSON.stringify(background)};
export const OG_FOREGROUND = ${JSON.stringify(foreground)};
export const OG_MUTED_FOREGROUND = ${JSON.stringify(mutedForeground)};

export const OG_TITLE_STYLE = {
    fontSize: ${titleFontSize},
    fontWeight: ${titleFontWeight},
    lineHeight: ${titleLineHeight},
    letterSpacing: ${titleLetterSpacing},
} as const;

export const OG_SUBTITLE_STYLE = {
    fontSize: ${subtitleFontSize},
    fontWeight: 400,
    lineHeight: ${subtitleLineHeight},
    marginTop: ${subtitleMarginTop},
} as const;

export const OG_CURSOR_STYLE = {
    widthEm: ${cursor.widthEm},
    heightEm: ${cursor.heightEm},
    marginLeftEm: ${cursor.marginLeftEm},
    marginRightEm: ${cursor.marginRightEm},
} as const;

export const OG_SUBTITLE_TEXT = ${JSON.stringify(subtitleText)};
`;

    if (process.argv.includes("--check")) {
        let current = "";
        try {
            current = await readFile(outFile, "utf8");
        } catch {}
        if (current !== output) {
            fail(
                `stale ${outFile}; run \`node scripts/og-tokens.mjs\` after a build`,
            );
        }
        console.log("og-tokens: in sync");
        return;
    }

    await writeFile(outFile, output);
    console.log(`og-tokens: wrote ${outFile}`);
}

await main();
