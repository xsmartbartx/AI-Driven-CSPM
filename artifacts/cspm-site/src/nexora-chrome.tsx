import type { HTMLAttributes } from "react";

/*
 * The NEXORA top bar and footer, shared with onenexora.com. index.html loads public/nexora-chrome/,
 * a copy of the vendored chrome that the NEXORA repository builds (npm run vendor -w @nexora/chrome;
 * see its README). Do not edit those files; copy a new build over them.
 */

type ChromeElementProps = HTMLAttributes<HTMLElement> &
  Record<`${string}-${string}` | "product" | "sections", string | undefined>;

declare module "react" {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace JSX {
    interface IntrinsicElements {
      "nexora-bar": Partial<ChromeElementProps>;
      "nexora-footer": Partial<ChromeElementProps>;
    }
  }
}

const SECTIONS = JSON.stringify([
  { label: "Product", href: "/" },
  { label: "Pricing", href: "/pricing", match: "/pricing" },
  { label: "Docs", href: "/docs", match: "/docs" },
]);

/** The NEXORA bar with CSPM's own nav under it. */
export function ProductBar({ openHref }: { openHref: string }) {
  return (
    <nexora-bar
      product="CSPM"
      product-href="/"
      sections={SECTIONS}
      open-label="Open CSPM"
      open-href={openHref}
      theme-fallback="system"
    />
  );
}

export function NexoraFooter() {
  return <nexora-footer theme-fallback="system" />;
}
