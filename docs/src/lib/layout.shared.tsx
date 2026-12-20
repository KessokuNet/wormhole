import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import { appName, docsRoute, gitConfig } from "./shared";

export function baseOptions(): BaseLayoutProps {
    return {
        nav: {
            // JSX supported. Inline SVG so currentColor inherits
            // the header theme; an <img> SVG cannot.
            title: (
                <>
                    <svg
                        viewBox="0 0 16 16"
                        fill="currentColor"
                        className="size-5"
                        aria-hidden="true"
                    >
                        <path d="M6.655 7.597c.405-.172.728-.493.902-.897L9.999 1.043h1c2.209 0 4 1.791 4 4v.957l-5.669 2.487c-.396.174-.712.492-.884.889L6 15.043h-1c-2.209 0-4-1.791-4-4V9.999l5.655-2.403Zm-4.655 3.403v.63c0 1.333 1.081 2.414 2.414 2.414h.603v-.63c0-1.333-1.081-2.414-2.414-2.414H2Z" />
                        <path d="M6.4 5.7c.166.221.121.534-.1.7-.221.166-.534.121-.7-.1l-3-4c-.166-.221-.121-.534.1-.7.221-.166.534-.121.7.1l3 4Z" />
                        <path d="M9.6 10.3c-.166-.221-.121-.534.1-.7.221-.166.534-.121.7.1l3 4c.166.221.121.534-.1.7-.221.166-.534.121-.7-.1l-3-4Z" />
                    </svg>
                    {appName}
                </>
            ),
        },
        links: [
            {
                type: "custom",
                secondary: true,
                children: (
                    <a
                        href={docsRoute}
                        className="inline-flex items-center p-2 text-sm text-fd-muted-foreground transition-colors hover:text-fd-accent-foreground"
                    >
                        Docs
                    </a>
                ),
            },
        ],
        searchToggle: {
            enabled: false,
        },
        slots: {
            searchTrigger: false,
        },
        githubUrl: `https://github.com/${gitConfig.user}/${gitConfig.repo}`,
    };
}
