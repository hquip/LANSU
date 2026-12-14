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

function followsReplacement(offset: number, start: number, end: number, insertBeforePaste = false) {
  return start === end && !insertBeforePaste ? offset > start : offset >= end;
}

export function replaceComposerText(
  draft: ComposerDraft,
  start: number,
  end: number,
  insert: string,
  insertBeforePaste = false,
): ComposerDraft {
  return {
    text: draft.text.slice(0, start) + insert + draft.text.slice(end),
    pastes: draft.pastes.map((paste) => {
      if (followsReplacement(paste.offset, start, end, insertBeforePaste)) {
        return { ...paste, offset: paste.offset + insert.length - (end - start) };
      }
      return paste.offset <= start ? paste : { ...paste, offset: start };
    }),
  };
}

export function editComposerText(
  draft: ComposerDraft,
  text: string,
  caret: number,
  selection?: { start: number; end: number; insertBeforePaste?: boolean },
): ComposerDraft {
  if (!draft.pastes.length || draft.text === text) return { ...draft, text };
  if (selection && (selection.start < selection.end || selection.insertBeforePaste)) {
    const { start, end, insertBeforePaste } = selection;
    const insertEnd = text.length - (draft.text.length - end);
    if (insertEnd >= start && text.startsWith(draft.text.slice(0, start)) && text.endsWith(draft.text.slice(end))) {
      return replaceComposerText(draft, start, end, text.slice(start, insertEnd), insertBeforePaste);
    }
  }
  let oldEnd = draft.text.length;
  let newEnd = text.length;
  while (oldEnd > 0 && newEnd > caret && draft.text[oldEnd - 1] === text[newEnd - 1]) {
    oldEnd--;
    newEnd--;
  }
  let start = Math.min(caret, oldEnd, newEnd);
  if (!draft.text.startsWith(text.slice(0, start))) {
    const limit = start;
    start = 0;
    while (start < limit && draft.text[start] === text[start]) start++;
  }
  return replaceComposerText(draft, start, oldEnd, text.slice(start, newEnd));
}

export function collapsePaste(draft: ComposerDraft, start: number, end: number, clipboardText: string): ComposerDraft {
  const { text, pastes } = replaceComposerText(draft, start, end, "");
  const pasted = clipboardText.replace(/\r\n?/g, "\n");
  const sample = pasted.trimStart();
  const preview = sample.slice(0, 80).replace(/\s+/g, " ").trimEnd() + (sample.length > 80 ? "…" : "");
  const paste = { id: ++nextPasteId, offset: start, text: pasted, preview };
  const next = draft.pastes.findIndex((item) => followsReplacement(item.offset, start, end));
  return { text, pastes: next < 0 ? [...pastes, paste] : [...pastes.slice(0, next), paste, ...pastes.slice(next)] };
}

export function removePaste(draft: ComposerDraft, id: number): ComposerDraft {
  return { ...draft, pastes: draft.pastes.filter((paste) => paste.id !== id) };
}

export function expandPaste(draft: ComposerDraft, id: number) {
  const index = draft.pastes.findIndex((paste) => paste.id === id);
  if (index < 0) return null;
  const { offset, text } = draft.pastes[index];
  return {
    draft: {
      text: draft.text.slice(0, offset) + text + draft.text.slice(offset),
      pastes: [
        ...draft.pastes.slice(0, index),
        ...draft.pastes.slice(index + 1).map((paste) => ({ ...paste, offset: paste.offset + text.length })),
      ],
    },
    caret: offset + text.length,
  };
}
