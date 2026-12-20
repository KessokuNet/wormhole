import {
    OG_BACKGROUND,
    OG_CURSOR_STYLE,
    OG_FOREGROUND,
    OG_MUTED_FOREGROUND,
    OG_SUBTITLE_STYLE,
    OG_SUBTITLE_TEXT,
    OG_TITLE_STYLE,
} from "./tokens";

// Recursive Mono here is a static instance (MONO=1 baked in by
// scripts/og-fonts.mjs); Satori cannot select variable axes.
const FONT_FAMILY = "Recursive Mono";

// Logo mark (same paths as public/favicon.svg), as an inline
// SVG sized and positioned by Satori's flex layout. The two
// short parallelogram paths are the diagonal bars; the
// fill:none paths in the source are construction guides.
const LOGO_PATHS = [
    "M6.655 7.597c.405-.172.728-.493.902-.897L9.999 1.043h1c2.209 0 4 1.791 4 4v.957l-5.669 2.487c-.396.174-.712.492-.884.889L6 15.043h-1c-2.209 0-4-1.791-4-4V9.999l5.655-2.403Zm-4.655 3.403v.63c0 1.333 1.081 2.414 2.414 2.414h.603v-.63c0-1.333-1.081-2.414-2.414-2.414H2Z",
    "M6.4 5.7c.166.221.121.534-.1.7-.221.166-.534.121-.7-.1l-3-4c-.166-.221-.121-.534.1-.7.221-.166.534-.121.7.1l3 4Z",
    "M9.6 10.3c-.166-.221-.121-.534.1-.7.221-.166.534-.121.7.1l3 4c.166.221.121.534-.1.7-.221.166-.534.121-.7-.1l-3-4Z",
];

export function Hero() {
    return (
        <div
            style={{
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                width: "100%",
                height: "100%",
                backgroundColor: OG_BACKGROUND,
                color: OG_FOREGROUND,
                fontFamily: FONT_FAMILY,
                textAlign: "center",
            }}
        >
            <div
                style={{
                    position: "absolute",
                    top: 64,
                    right: 64,
                    display: "flex",
                    width: 96,
                    height: 96,
                }}
            >
                <svg
                    width="96"
                    height="96"
                    viewBox="0 0 16 16"
                    fill={OG_FOREGROUND}
                >
                    {LOGO_PATHS.map((d) => (
                        <path key={d} d={d} />
                    ))}
                </svg>
            </div>
            <div
                style={{
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "center",
                    fontFamily: FONT_FAMILY,
                    fontSize: OG_TITLE_STYLE.fontSize,
                    fontWeight: OG_TITLE_STYLE.fontWeight,
                    lineHeight: OG_TITLE_STYLE.lineHeight,
                    letterSpacing: `${OG_TITLE_STYLE.letterSpacing}em`,
                }}
            >
                <span>from localhost</span>
                <span
                    style={{
                        display: "flex",
                        flexDirection: "row",
                        alignItems: "baseline",
                    }}
                >
                    to globalhost.
                    <span
                        style={{
                            display: "inline-block",
                            width: `${OG_CURSOR_STYLE.widthEm}em`,
                            height: `${OG_CURSOR_STYLE.heightEm}em`,
                            marginLeft: `${OG_CURSOR_STYLE.marginLeftEm}em`,
                            marginRight: `${OG_CURSOR_STYLE.marginRightEm}em`,
                            backgroundColor: OG_FOREGROUND,
                        }}
                    >
                        {" "}
                    </span>
                </span>
            </div>
            <p
                style={{
                    fontFamily: FONT_FAMILY,
                    fontSize: OG_SUBTITLE_STYLE.fontSize,
                    fontWeight: OG_SUBTITLE_STYLE.fontWeight,
                    lineHeight: OG_SUBTITLE_STYLE.lineHeight,
                    marginTop: OG_SUBTITLE_STYLE.marginTop,
                    color: OG_MUTED_FOREGROUND,
                }}
            >
                {OG_SUBTITLE_TEXT}
            </p>
        </div>
    );
}

export { OG_BACKGROUND };
