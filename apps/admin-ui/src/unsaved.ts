/**
 * Asks before input in an editor form is dropped. Sections follow the URL hash,
 * so every way out of a form except a successful save ends up here.
 */
const QUESTION = "Leave without saving? Your changes on this page will be lost.";
let editedAt: string | undefined;

export const markEdited = () => { editedAt = location.href; };
export const forgetEdits = () => { editedAt = undefined; };
const hasUnsavedInput = () => editedAt !== undefined && document.querySelector("form.editor") !== null;
export const mayLeave = () => !hasUnsavedInput() || confirm(QUESTION);

/** Call before the sections mount: its hashchange listener has to run first. */
export function guardUnsavedInput() {
  document.addEventListener("input", (event) => {
    if ((event.target as Element).closest("form.editor")) markEdited();
  });
  window.addEventListener("hashchange", (event) => {
    if (location.href === editedAt) return;
    if (mayLeave()) return forgetEdits();
    event.stopImmediatePropagation();
    history.pushState(null, "", editedAt);
  });
  window.addEventListener("beforeunload", (event) => {
    if (hasUnsavedInput()) event.preventDefault();
  });
}
