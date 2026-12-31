import { tick } from "svelte";
import { forgetEdits } from "./unsaved";

export async function focusHeading() {
  await tick();
  document.querySelector<HTMLElement>("main h1")?.focus({ preventScroll: true });
}

// Keep record identifiers in their own segment, including identifiers containing slashes.
export function sectionNavigation(section: string) {
  const root = "#" + section;
  const href = (...parts: string[]) => [root, ...parts.map(encodeURIComponent)].join("/");
  function parts() {
    const [prefix, ...segments] = location.hash.split("/");
    if (prefix !== root) return null;
    try { return segments.map(decodeURIComponent); }
    catch { return ["invalid"]; }
  }
  function go(...segments: string[]) {
    const target = href(...segments);
    if (location.hash === target) return;
    history.pushState({ parent: location.hash }, "", target);
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  }
  function follow(event: MouseEvent, ...segments: string[]) {
    if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    go(...segments);
  }
  /** Moves on without asking, for example after a form was saved. */
  function replace(...segments: string[]) {
    forgetEdits();
    history.replaceState(history.state, "", href(...segments));
  }
  function up(...segments: string[]) {
    if (history.state?.parent === href(...segments)) history.back();
    else {
      history.replaceState(history.state, "", href(...segments));
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    }
  }
  return { href, parts, go, follow, replace, up };
}
