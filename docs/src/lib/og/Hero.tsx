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
