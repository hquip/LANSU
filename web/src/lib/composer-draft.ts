type PastedText = {
  id: number;
  offset: number;
  text: string;
  preview: string;
};

export type ComposerDraft = {
  text: string;
  pastes: readonly PastedText[];
};

// Without a card to its right, the caret follows all cards at the same textarea offset.
export type ComposerCaret = { offset: number; beforePasteId?: number };

export type ComposerSelection = { start: number; end: number; inputType?: string };

type NavigationKey = Pick<KeyboardEvent, "key" | "shiftKey" | "ctrlKey" | "metaKey" | "altKey">;
type CaretPlacement = "before" | "after" | "horizontal-left" | "horizontal-right";
export type ComposerNavigation = { key: string; placement: CaretPlacement; start: number; end: number };

type ComposerEdit = { draft: ComposerDraft; caret: ComposerCaret };

export const emptyComposerDraft: ComposerDraft = { text: "", pastes: [] };
const longPasteLength = 2000;
let nextPasteId = 0;

export function shouldCollapsePaste(text: string) {
  if (text.length > longPasteLength) return true;
  let lineBreaks = 0;
  for (const _ of text.matchAll(/\r\n?|\n/g)) {
    if (++lineBreaks >= 20) return true;
  }
  return false;
}

export function composerMessage({ text, pastes }: ComposerDraft) {
  if (!pastes.length) return text;
  const parts: string[] = [];
  let start = 0;
  for (const paste of pastes) {
    parts.push(text.slice(start, paste.offset), paste.text);
    start = paste.offset;
  }
  parts.push(text.slice(start));
  return parts.join("");
}

export function hasComposerText({ text, pastes }: ComposerDraft) {
  return pastes.some((paste) => Boolean(paste.preview)) || !!text.trim();
}

function followingPasteIndex({ pastes }: ComposerDraft, start: number, end: number, caret?: ComposerCaret) {
  const index = pastes.findIndex(
    (paste) =>
      paste.offset > end ||
      (paste.offset === end && (start < end || (caret?.offset === end && paste.id === caret.beforePasteId))),
  );
  return index === -1 ? pastes.length : index;
}

export function pasteBeforeCaret(draft: ComposerDraft, caret: ComposerCaret) {
  return draft.pastes[followingPasteIndex(draft, caret.offset, caret.offset, caret) - 1];
}

function caretBeforeCard(draft: ComposerDraft, offset: number, index: number): ComposerCaret {
  const paste = draft.pastes[index];
  return paste?.offset === offset ? { offset, beforePasteId: paste.id } : { offset };
}

export function composerNavigation(event: NavigationKey, start: number, end: number): ComposerNavigation | undefined {
  const { key, shiftKey, ctrlKey, metaKey, altKey } = event;
  const plain = !shiftKey && !ctrlKey && !metaKey && !altKey;
  let placement: CaretPlacement;
  if (key === "Home") placement = "before";
  else if (key === "End" || key === "ArrowUp" || key === "ArrowDown") placement = "after";
  else if (key === "ArrowLeft" || key === "ArrowRight") {
    placement = plain ? (key === "ArrowLeft" ? "horizontal-left" : "horizontal-right") : "after";
  } else if ((ctrlKey || metaKey) && !altKey && key.toLowerCase() === "a") placement = "after";
  else return;
  return { key, placement, start, end };
}

export function placeComposerCaret(
  draft: ComposerDraft,
  start: number,
  end: number,
  previous?: ComposerCaret | null,
  navigation?: ComposerNavigation,
): ComposerCaret {
  if (start !== end) return { offset: start };
  const placement = navigation?.placement;
  if (
    (!placement || (placement.startsWith("horizontal") && navigation?.start === start && navigation.end === end)) &&
    previous?.offset === start
  ) return previous;
  if (placement === "before" || (placement === "horizontal-right" && navigation?.start !== start)) {
    return caretBeforeCard(draft, start, draft.pastes.findIndex((paste) => paste.offset === start));
  }
  return { offset: start };
}

export function stepAcrossPaste(draft: ComposerDraft, caret: ComposerCaret, direction: -1 | 1) {
  const { offset } = caret;
  const next = followingPasteIndex(draft, offset, offset, caret);
  const crossed = direction < 0 ? next - 1 : next;
  if (draft.pastes[crossed]?.offset !== offset) return;
  return caretBeforeCard(draft, offset, next + direction);
}

function replaceRange(
  draft: ComposerDraft,
  start: number,
  end: number,
  insert: string,
  following: number,
): ComposerEdit {
  const offset = start + insert.length;
  const trailing = draft.pastes[following];
  return {
    draft: {
      text: draft.text.slice(0, start) + insert + draft.text.slice(end),
      pastes: draft.pastes.map((paste, index) => {
        const adjustedOffset = index >= following ? paste.offset + offset - end : Math.min(paste.offset, start);
        return adjustedOffset === paste.offset ? paste : { ...paste, offset: adjustedOffset };
      }),
    },
    caret: trailing?.offset === end ? { offset, beforePasteId: trailing.id } : { offset },
  };
}

export function replaceComposerText(
  draft: ComposerDraft,
  start: number,
  end: number,
  insert: string,
  caret?: ComposerCaret,
) {
  return replaceRange(draft, start, end, insert, followingPasteIndex(draft, start, end, caret));
}

export function editComposerText(
  draft: ComposerDraft,
  text: string,
  offset: number,
  selection?: ComposerSelection,
  previousCaret?: ComposerCaret,
): ComposerEdit {
  if (!draft.pastes.length || draft.text === text) {
    return { draft: { ...draft, text }, caret: previousCaret?.offset === offset ? previousCaret : { offset } };
  }
  if (selection) {
    const { start, end, inputType } = selection;
    if (start === end && inputType?.startsWith("delete")) {
      const deletedLength = draft.text.length - text.length;
      const backward = inputType.endsWith("Backward");
      const forward = inputType.endsWith("Forward");
      if (deletedLength > 0 && ((backward && offset + deletedLength === start) || (forward && offset === start))) {
        const oldEnd = offset + deletedLength;
        if (text === draft.text.slice(0, offset) + draft.text.slice(oldEnd)) {
          const caret = previousCaret?.offset === start ? previousCaret : { offset: start };
          const firstOnRight = followingPasteIndex(draft, start, start, caret);
          const edit = replaceComposerText(draft, offset, oldEnd, "");
          return { ...edit, caret: caretBeforeCard(edit.draft, offset, firstOnRight) };
        }
      }
    }
    const insertEnd = text.length - (draft.text.length - end);
    if (
      (start < end || insertEnd === offset) &&
      insertEnd >= start &&
      text.startsWith(draft.text.slice(0, start)) &&
      text.endsWith(draft.text.slice(end))
    ) {
      const edit = replaceComposerText(draft, start, end, text.slice(start, insertEnd), previousCaret);
      return edit.caret.offset === offset ? edit : { ...edit, caret: { offset } };
    }
  }
  let oldEnd = draft.text.length;
  let newEnd = text.length;
  while (oldEnd > 0 && newEnd > offset && draft.text[oldEnd - 1] === text[newEnd - 1]) {
    oldEnd--;
    newEnd--;
  }
  let start = Math.min(offset, oldEnd, newEnd);
  if (!draft.text.startsWith(text.slice(0, start))) {
    const limit = start;
    start = 0;
    while (start < limit && draft.text[start] === text[start]) start++;
  }
  const edit = replaceComposerText(draft, start, oldEnd, text.slice(start, newEnd), previousCaret);
  return edit.caret.offset === offset ? edit : { ...edit, caret: { offset } };
}

export function collapsePaste(
  draft: ComposerDraft,
  start: number,
  end: number,
  clipboardText: string,
  caret?: ComposerCaret,
): ComposerEdit {
  const following = followingPasteIndex(draft, start, end, caret);
  const edit = replaceRange(draft, start, end, "", following);
  const { text, pastes } = edit.draft;
  const pasted = clipboardText.replace(/\r\n?/g, "\n");
  const sample = pasted.trimStart();
  const preview = sample.slice(0, 80).replace(/\s+/g, " ").trimEnd() + (sample.length > 80 ? "…" : "");
  const paste = { id: ++nextPasteId, offset: start, text: pasted, preview };
  return {
    draft: { text, pastes: [...pastes.slice(0, following), paste, ...pastes.slice(following)] },
    caret: edit.caret,
  };
}

export function removePaste(draft: ComposerDraft, id: number, caret: ComposerCaret | null = null) {
  const index = draft.pastes.findIndex((paste) => paste.id === id);
  if (index < 0) return { draft, caret };
  const next = draft.pastes[index + 1];
  return {
    draft: { ...draft, pastes: [...draft.pastes.slice(0, index), ...draft.pastes.slice(index + 1)] },
    caret: caret?.beforePasteId === id
      ? { offset: caret.offset, beforePasteId: next?.offset === caret.offset ? next.id : undefined }
      : caret,
  };
}

export function expandPaste(draft: ComposerDraft, id: number) {
  const index = draft.pastes.findIndex((paste) => paste.id === id);
  if (index < 0) return null;
  const { offset, text } = draft.pastes[index];
  const next = draft.pastes[index + 1];
  return {
    draft: {
      text: draft.text.slice(0, offset) + text + draft.text.slice(offset),
      pastes: [
        ...draft.pastes.slice(0, index),
        ...draft.pastes.slice(index + 1).map((paste) => ({ ...paste, offset: paste.offset + text.length })),
      ],
    },
    caret: { offset: offset + text.length, beforePasteId: next?.offset === offset ? next.id : undefined },
  };
}
