import { useEffect, useState } from "react";
import { HomeLayout } from "fumadocs-ui/layouts/home";
import { DefaultNotFound } from "fumadocs-ui/layouts/home/not-found";
import { Provider, type ProviderProps } from "@/components/provider";
import { baseOptions } from "@/lib/layout.shared";
import {
    Tooltip,
    TooltipContent,
    TooltipProvider,
    TooltipTrigger,
} from "@/components/ui/tooltip";

/**
 * The React island of pages in the home layout, the content is passed as children.
 */
export function Home({ children, ...props }: ProviderProps) {
    return (
        <Provider {...props}>
            <HomeLayout {...baseOptions()}>{children}</HomeLayout>
        </Provider>
    );
}

const terminalLines = [
    "$ wormhole server",
    "",
    "2026-12-19 INFO  wormhole::server: cert store ready: CA and server certificate loaded, token auth enabled with store key",
    "2026-12-19 INFO  wormhole::server: QUIC transport endpoint ready local_addr=0.0.0.0:4433",
];

const clientLines = [
    "$ wormhole client --relay-addr 127.0.0.1:4433 -p 8080:127.0.0.1:3000",
    "",
    "2026-12-19 INFO  wormhole::client: using CA certificate from cert store",
    "2026-12-19 INFO  wormhole::client: using client token from cert store",
    "2026-12-19 INFO  wormhole_core::backends::userspace: connected to relay server relay=127.0.0.1:4433",
];

function TermCard({ title, lines }: { title: string; lines: string[] }) {
    return (
        <div className="overflow-hidden rounded-xl border border-fd-border bg-[#101418] text-left shadow-2xl">
            <div className="border-b border-white/10 px-4 py-3">
                <span className="font-mono text-xs text-white/60">{title}</span>
            </div>
            <pre className="term-body">
                {lines.map((line, i) => (
                    <div
                        key={i}
                        className={
                            line.startsWith("$") ? "text-[#7ee787]" : undefined
                        }
                    >
                        {line || "\u00a0"}
                    </div>
                ))}
            </pre>
        </div>
    );
}

// Hero word rotator, TTY style: types each word character by
// character behind a blinking block cursor, holds it, then
// erases it. The box shrink-wraps the current text, so the
// centered second line recenters on every keystroke around the
// same axis as the line above it. With reduced motion the
// first word stays static and the cursor does not blink.
const heroWords = [
    "globalhost.",
    "your VPS.",
    "the cloud.",
    "a bastion.",
    "a friend.",
    "another host.",
    "another site.",
    "anywhere.",
];

function TtyWord({ words }: { words: string[] }) {
    const [text, setText] = useState(words[0] ?? "");

    useEffect(() => {
        if (
            words.length < 2 ||
            window.matchMedia("(prefers-reduced-motion: reduce)").matches
        )
            return;

        const typeDelay = 80;
        const eraseDelay = 40;
        const pauseDelay = 300;
        const holdDelay = 2200;
        let timer: number;
        let cancelled = false;
        let index = 0;

        const after = (ms: number, step: () => void) => {
            timer = window.setTimeout(() => {
                if (!cancelled) step();
            }, ms);
        };

        const typeFrom = (position: number) => {
            const word = words[index];
            if (position >= word.length) {
                after(holdDelay, erase);
                return;
            }
            setText(word.slice(0, position + 1));
            after(typeDelay, () => typeFrom(position + 1));
        };

        const erase = () => {
            setText((current) => {
                if (current.length === 0) {
                    index = (index + 1) % words.length;
                    after(pauseDelay, () => typeFrom(0));
                    return current;
                }
                after(eraseDelay, erase);
                return current.slice(0, -1);
            });
        };

        after(holdDelay, erase);
        return () => {
            cancelled = true;
            window.clearTimeout(timer);
        };
    }, [words]);

    return (
        <>
            <span className="sr-only">{words[0]}</span>
            <span
                aria-hidden
                className="relative inline-block h-[1em] whitespace-nowrap text-left align-baseline"
            >
                <span className="whitespace-nowrap">
                    {text || "\u200b"}
                    <span
                        aria-hidden
                        className="tty-cursor"
                    />
                </span>
            </span>
        </>
    );
}

export function Landing() {
    const [fontsReady, setFontsReady] = useState(false);

    useEffect(() => {
        let cancelled = false;
        const fallback = window.setTimeout(() => {
            if (!cancelled) setFontsReady(true);
        }, 600);
        void document.fonts
            .load('600 48px "Recursive Variable"')
            .then(() => {
                if (!cancelled) {
                    window.clearTimeout(fallback);
                    setFontsReady(true);
                }
            })
            .catch(() => {
                if (!cancelled) {
                    window.clearTimeout(fallback);
                    setFontsReady(true);
                }
            });
        return () => {
            cancelled = true;
            window.clearTimeout(fallback);
        };
    }, []);

    return (
        <TooltipProvider>
        <div className="mx-auto w-full max-w-2xl px-4 pb-24 sm:px-6">
            <section
                className={`pt-16 text-center sm:pt-24 ${fontsReady ? "hero-fonts-ready" : "hero-fonts-pending"}`}
            >
                <h1 className="hero-title">
                    <span className="block">from localhost</span>
                    <span className="block">
                        to <TtyWord words={heroWords} />
                    </span>
                </h1>
                <p className="mx-auto mt-5 max-w-2xl font-mono text-lg leading-relaxed text-fd-muted-foreground">
                    publish a port to literally anywhere.
                </p>
                <div className="mt-8 flex flex-col items-center gap-3">
                    <a
                        href="/docs/quickstart"
                        className="cta-button"
                    >
                        get started
                    </a>
                    {/*<code className="rounded-lg border border-fd-border bg-fd-card px-4 py-2.5 font-mono text-sm text-fd-foreground">
                        wormhole client -p 8080:127.0.0.1:3000
                    </code>*/}
                </div>
            </section>

            <section aria-label="Features" className="mt-14">
                <ul className="grid list-none gap-4 p-0 sm:grid-cols-2">
                    <li className="card">
                        <h3 className="card-title">
                            blazingly fast
                        </h3>
                        <p className="card-body">
                            written in Rust, wormhole manages threads and memory
                            efficiently, and also uses QUIC for low-latency
                            transport. it can handle hundreds of concurrent
                            connections on a single relay server
                            <sup>
                                <Tooltip>
                                    <TooltipTrigger asChild>
                                        <button
                                            type="button"
                                            aria-label="Footnote 1"
                                            className="footnote-link"
                                        >
                                            [1]
                                        </button>
                                    </TooltipTrigger>
                                    <TooltipContent className="footnote-tooltip">
                                        through local loopback benchmarks
                                        against echo/sink services; see{" "}
                                        <code className="tooltip-code">
                                            benches/benchmark.py
                                        </code>{" "}
                                        in the repository.
                                    </TooltipContent>
                                </Tooltip>
                            </sup>
                            .
                        </p>
                    </li>
                    <li className="card">
                        <h3 className="card-title">
                            encrypted and future-ready
                        </h3>
                        <p className="card-body">
                            wormhole's QUIC tunnels are end-to-end encrypted
                            over TLS, with post-quantum ciphers
                            <sup>
                                <Tooltip>
                                    <TooltipTrigger asChild>
                                        <button
                                            type="button"
                                            aria-label="Footnote 2"
                                            className="footnote-link"
                                        >
                                            [2]
                                        </button>
                                    </TooltipTrigger>
                                    <TooltipContent className="footnote-tooltip">
                                        QUIC over TLS 1.3 with ML-DSA-65 signed
                                        client tokens; see{" "}
                                        <a
                                            href="/docs/authentication"
                                            className="tooltip-link"
                                        >
                                            authentication
                                        </a>
                                        .
                                    </TooltipContent>
                                </Tooltip>
                            </sup>
                            .
                        </p>
                    </li>
                    <li className="card sm:col-span-2">
                        <h3 className="card-title">
                            forward from anywhere
                        </h3>
                        <p className="card-body">
                            no more port-forwarding on vendor router boxes, no
                            more begging your ISP for a public /32, and no more
                            CGNAT headaches. wormhole punches through NAT and
                            reaches out to a relay server, which publishes your
                            service on the public internet or a private site
                            <sup>
                                <Tooltip>
                                    <TooltipTrigger asChild>
                                        <button
                                            type="button"
                                            aria-label="Footnote 3"
                                            className="footnote-link"
                                        >
                                            [3]
                                        </button>
                                    </TooltipTrigger>
                                    <TooltipContent className="footnote-tooltip">
                                        provided the client can access the relay server. see{" "}
                                        <a
                                            href="/docs/quickstart"
                                            className="tooltip-link"
                                        >
                                            quickstart
                                        </a>{" "}
                                        and{" "}
                                        <a
                                            href="/docs/authentication#across-multiple-machines"
                                            className="tooltip-link"
                                        >
                                            across multiple machines
                                        </a>
                                        .
                                    </TooltipContent>
                                </Tooltip>
                            </sup>
                            .
                        </p>
                    </li>
                </ul>
            </section>
            {/*
            <section
                aria-label="Terminal examples"
                className="mt-14 grid gap-4"
            >
                <TermCard
                    title="terminal - relay server"
                    lines={terminalLines}
                />
                <TermCard title="terminal - client" lines={clientLines} />
            </section>*/}
        </div>
        </TooltipProvider>
    );
}

export function NotFound(props: ProviderProps) {
    return (
        <Home {...props}>
            <DefaultNotFound />
        </Home>
    );
}
