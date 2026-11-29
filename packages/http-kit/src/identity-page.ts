import { readFileSync } from "node:fs";

// Inline the console's base stylesheet so sign-in also works with the
// provider's restrictive content policy and without browser JavaScript.
const theme = readFileSync(new URL("../identity.css", import.meta.url), "utf8");

/** Both arguments are trusted page markup; callers escape dynamic HTML values. */
export function identityPage(title: string, body: string): string {
  return `<!doctype html>
<html lang="en"><head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <style>${theme}
    .identity-page { max-width: 34rem; overflow-wrap: anywhere; }
    .identity-page form { display: grid; gap: 12px; margin-top: 18px; }
    .identity-page form > button { justify-self: start; }
    .inline { display: flex; align-items: center; gap: 8px; }
    .error, .warning { padding: 12px 16px; border-left: 3px solid #c67373; background: #302022; color: #d6b7b7; }
    .warning { border-color: #c6a66e; color: #cec0a7; background: #29251f; }
    .codes { columns: 2; padding-left: 1.3rem; }
    details { margin-block: 16px; } summary { cursor: pointer; }
  </style>
</head><body><div id="app">
  <header class="masthead"><strong class="brand">Nightmoss Identity</strong></header>
  <main class="identity-page">${body}</main>
</div></body></html>`;
}
