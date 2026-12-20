// @ts-check
import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import react from "@astrojs/react";
import reactSwc from "@vitejs/plugin-react-swc";
import fumadocs from "@fumadocs/astro";

// SWC does the JSX transform (vite.oxc is off). Fast Refresh instrumentation
// is disabled because Astro loads islands in its SSR environment too, where
// the refresh signature call breaks hooks during server rendering. MDX files
// are left to Fumadocs/Astro and must not reach SWC.
const swcReact = reactSwc({
    disableOxcRecommendation: true,
    parserConfig: (id) => {
        const file = id.split("?")[0];
        if (file.endsWith(".mdx")) return undefined;
        if (file.endsWith(".tsx")) return { syntax: "typescript", tsx: true };
        if (file.endsWith(".ts") || file.endsWith(".mts"))
            return { syntax: "typescript", tsx: false };
        if (file.endsWith(".jsx")) return { syntax: "ecmascript", jsx: true };
        return undefined;
    },
    useAtYourOwnRisk_mutateSwcOptions: (options) => {
        const reactOptions = options.jsc?.transform?.react;
        if (reactOptions && typeof reactOptions === "object") {
            reactOptions.refresh = false;
        }
    },
});

export default defineConfig({
    site: "https://wormhole.nijika.dev",
    integrations: [
        react(),
        fumadocs({
            components: "./src/components/mdx.tsx",
        }),
    ],
    vite: {
        plugins: [tailwindcss(), ...swcReact],
        oxc: false,
    },
});
