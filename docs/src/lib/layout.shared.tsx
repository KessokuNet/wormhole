import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import { appName, docsRoute, gitConfig } from "./shared";

export function baseOptions(): BaseLayoutProps {
    return {
        nav: {
            // JSX supported
            title: appName,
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
