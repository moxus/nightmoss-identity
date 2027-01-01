import { readFileSync } from "node:fs";

// Inline the console's base stylesheet so sign-in also works with the
// provider's restrictive content policy and without browser JavaScript.
const theme = readFileSync(new URL("../identity.css", import.meta.url), "utf8");

export interface LoginBranding {
  readonly accentColor?: string;
  readonly logoPng?: Buffer;
}

function accentStyle(color?: string): string {
  if (!color || !/^#[0-9a-f]{6}$/iu.test(color)) return "";
  const linearChannel = (start: number) => {
    const channel = parseInt(color.slice(start, start + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  };
  const luminance = 0.2126 * linearChannel(1) + 0.7152 * linearChannel(3) + 0.0722 * linearChannel(5);
  const foreground = luminance > 0.179 ? "#000" : "#fff";
  // Move the hover color away from the label to preserve text contrast.
  const hoverMix = foreground === "#000" ? "white" : "black";
  return `:root { --primary: ${color}; --on-primary: ${foreground}; --primary-hover: color-mix(in srgb, ${color} 85%, ${hoverMix}); }`;
}

/** The title and body are trusted page markup; callers escape dynamic HTML values. */
export function identityPage(title: string, body: string, branding?: LoginBranding): string {
  return `<!doctype html>
<html lang="en"><head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <style>${theme}
    ${accentStyle(branding?.accentColor)}
    .client-logo { display: block; max-width: 10rem; max-height: 3rem; margin-bottom: 1rem; }
    .identity-page { max-width: 34rem; overflow-wrap: anywhere; }
    .identity-page form { display: grid; gap: 12px; margin-top: 18px; }
    .identity-page form > button { justify-self: start; }
    .inline { display: flex; align-items: center; gap: 8px; }
    .error, .warning { padding: 12px 16px; border-left: 3px solid var(--signal); background: var(--tint); color: var(--ink); }
    .warning { border-color: var(--ink); }
    .codes { columns: 2; padding-left: 1.3rem; }
    .qr { display: block; width: 100%; max-width: 15rem; margin-block: 16px; }
    .setup-key { user-select: all; -webkit-user-select: all; } .setup-key span { display: inline-block; margin-right: .5em; }
    .choices { display: grid; gap: 8px; margin: 0; padding: 12px 16px; border: 1px solid var(--line); }
    .choice { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 16px; }
    .choice label { display: flex; align-items: center; gap: 10px; flex: 1 1 12rem; min-height: 44px; }
    .choice input[type="checkbox"] { flex: none; width: 20px; height: 20px; margin: 0; }
    .choice select { width: auto; }
    details { margin-block: 16px; } summary { cursor: pointer; }
  </style>
</head><body><div id="app">
  <header class="masthead"><strong class="brand">Nightmoss Identity</strong></header>
  <main class="identity-page">${branding?.logoPng ? `<img class="client-logo" alt="" src="data:image/png;base64,${branding.logoPng.toString("base64")}">` : ""}${body}</main>
</div></body></html>`;
}
