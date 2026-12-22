import type { HTMLAttributes } from "react";

/*
 * The NEXORA top bar, shared with onenexora.com: the product menu, the search and the theme switch.
 * index.html loads public/nexora-chrome/, a copy of the vendored chrome that the NEXORA repository
 * builds (npm run vendor -w @nexora/chrome; see its README). Do not edit those files; copy a new
 * build over them.
 */

declare module "react" {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace JSX {
    interface IntrinsicElements {
      "nexora-bar": HTMLAttributes<HTMLElement> & { "theme-fallback"?: "light" | "dark" | "system" };
    }
  }
}

export const GlobalBar = () => <nexora-bar theme-fallback="system" />;
