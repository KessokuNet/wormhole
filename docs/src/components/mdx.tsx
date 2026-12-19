import defaultMdxComponents from "fumadocs-ui/mdx";
import { DocsBody } from "fumadocs-ui/layouts/docs/page";
import { Accordion, Accordions } from "fumadocs-ui/components/accordion";
import { Mermaid } from "@/components/mdx/mermaid";
import type { MDXComponents } from "mdx/types";

// Accordions is not in fumadocs-ui/mdx defaults, but importing it
// directly in MDX breaks in this Astro setup (island context is
// lost at prerender), so register it globally instead.
export function getMDXComponents(components?: MDXComponents) {
    return {
        ...defaultMdxComponents,
        Accordion,
        Accordions,
        Mermaid,
        ...components,
    } satisfies MDXComponents;
}

// for the Fumadocs integration, `wrapper` gives the content its prose styles
export default getMDXComponents({ wrapper: DocsBody });
