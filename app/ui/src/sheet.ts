import { $, fill, overlayHidden, overlayShown } from "./dom";

let onClose: (() => void) | null = null;

export function sheetOpen() {
  return !$("sheet").hidden;
}

export function openSheet(node: Node, close: (() => void) | null = null) {
  if (onClose) onClose();
  onClose = close;
  const ov = $("sheet");
  fill(ov, node);
  ov.hidden = false;
  overlayShown("sheet");
}

/** Closes the sheet if it still shows `node`: after an await, another sheet may be up. */
export function closeSheetOf(node: Node) {
  if ($("sheet").firstChild !== node) return false;
  closeSheet();
  return true;
}

export function closeSheet() {
  const ov = $("sheet");
  ov.hidden = true;
  ov.replaceChildren();
  if (onClose) onClose();
  onClose = null;
  overlayHidden("sheet");
}
