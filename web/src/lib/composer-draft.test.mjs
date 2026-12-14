import assert from "node:assert/strict";
import test from "node:test";
import {
  collapsePaste,
  composerNavigation,
  composerMessage,
  editComposerText,
  emptyComposerDraft,
  expandPaste,
  hasComposerText,
  pasteBeforeCaret,
  placeComposerCaret,
  removePaste,
  replaceComposerText,
  shouldCollapsePaste,
  stepAcrossPaste,
} from "./composer-draft.ts";

test("only long or multiline pastes collapse", () => {
  assert.equal(shouldCollapsePaste("简短文字\n"), false);
  assert.equal(shouldCollapsePaste("字".repeat(2000)), false);
  assert.equal(shouldCollapsePaste("字".repeat(2001)), true);
  assert.equal(shouldCollapsePaste("行\r\n".repeat(19)), false);
  assert.equal(shouldCollapsePaste("行\r\n".repeat(20)), true);
});

test("paste replaces the selected range without putting its content in the textarea", () => {
  const { draft } = collapsePaste({ ...emptyComposerDraft, text: "before replace after" }, 7, 14, "第一行\r\n第二行");
  assert.equal(draft.text, "before  after");
  assert.equal(composerMessage(draft), "before 第一行\n第二行 after");
  assert.equal(composerMessage(removePaste(draft, draft.pastes[0].id).draft), draft.text);
  const { draft: onlyPaste } = collapsePaste(emptyComposerDraft, 0, 0, "文本".repeat(2000));
  assert.equal(hasComposerText(onlyPaste), true);
  assert.ok(onlyPaste.pastes[0].preview.length < 100);
});

test("editing and expanding chips out of order keep the same message order", () => {
  const { draft: first } = collapsePaste({ ...emptyComposerDraft, text: "aa end" }, 2, 2, " [first]");
  const { draft: both } = collapsePaste(first, 2, 2, " [second]");
  const { draft: edited } = editComposerText(editComposerText(both, "aaa end", 3).draft, "aaa end!", 8);
  assert.equal(composerMessage(edited), "aa [first] [second]a end!");
  const { draft, caret } = expandPaste(edited, both.pastes[1].id);
  assert.equal(draft.text.slice(0, caret.offset), "aa [second]");
  assert.equal(composerMessage(draft), composerMessage(edited));
  assert.equal(expandPaste(draft, both.pastes[0].id).draft.text, composerMessage(edited));
});

test("repeated visible text does not move a chip before an insertion made earlier", () => {
  const { draft } = collapsePaste({ ...emptyComposerDraft, text: "aaaa" }, 2, 2, "chip");
  assert.equal(composerMessage(editComposerText(draft, "aaaaa", 1).draft), "aaachipaa");
  assert.equal(composerMessage(editComposerText(draft, "aaa", 1).draft), "achipaa");
});

test("replacement keeps cards at the trailing boundary after the new text", () => {
  const base = { ...emptyComposerDraft, text: "old rest" };
  const { draft: withLeading } = collapsePaste(base, 0, 0, "[leading]");
  const { draft: withInterior } = collapsePaste(withLeading, 1, 1, "[interior]");
  const { draft } = collapsePaste(withInterior, 3, 3, "[trailing]");
  assert.equal(
    composerMessage(replaceComposerText(draft, 0, 3, "new").draft),
    "[leading][interior]new[trailing] rest",
  );
  assert.equal(
    composerMessage(editComposerText(draft, "older rest", 5, { start: 0, end: 3 }).draft),
    "[leading][interior]older[trailing] rest",
  );
  assert.equal(
    composerMessage(collapsePaste(draft, 0, 3, "[paste]").draft),
    "[leading][interior][paste][trailing] rest",
  );
});

test("at one textarea offset, an existing caret stays before its card and a fresh caret follows all cards", () => {
  const first = collapsePaste(emptyComposerDraft, 0, 0, "[first]");
  const second = collapsePaste(first.draft, 0, 0, "[second]", first.caret);
  const third = collapsePaste(second.draft, 0, 0, "[third]", second.caret);
  const expanded = expandPaste(third.draft, first.draft.pastes[0].id);
  const inserted = collapsePaste(expanded.draft, 7, 7, "[inserted]", expanded.caret);
  assert.equal(pasteBeforeCaret(inserted.draft, inserted.caret).text, "[inserted]");
  assert.equal(composerMessage(inserted.draft), "[first][inserted][second][third]");

  const offset = inserted.caret.offset;
  const selection = { start: offset, end: offset };
  const removed = removePaste(inserted.draft, second.draft.pastes[1].id, inserted.caret);
  const before = editComposerText(removed.draft, "[first]text", offset + 4, selection, removed.caret);
  const after = editComposerText(removed.draft, "[first]text", offset + 4, selection, { offset });
  assert.equal(composerMessage(before.draft), "[first][inserted]text[third]");
  assert.equal(composerMessage(after.draft), "[first][inserted][third]text");
});

test("ordinary replacement and forward deletion keep typing before the trailing card", () => {
  const { draft } = collapsePaste({ ...emptyComposerDraft, text: "old tail" }, 3, 3, "[card]");
  const replaced = editComposerText(draft, "new tail", 3, { start: 0, end: 3 });
  const selection = { start: 3, end: 3 };
  const deleted = editComposerText(replaced.draft, "newtail", 3, { ...selection, inputType: "deleteContentForward" }, replaced.caret);
  const typed = editComposerText(deleted.draft, "new!tail", 4, selection, deleted.caret);
  assert.equal(composerMessage(typed.draft), "new![card]tail");
});

test("Backspace and Delete preserve the logical gap between cards", () => {
  const first = collapsePaste({ ...emptyComposerDraft, text: "Log: X" }, 5, 5, "[log]");
  const second = collapsePaste(first.draft, 5, 5, "[extra]", first.caret);
  const { draft } = second;
  const between = stepAcrossPaste(draft, second.caret, -1);
  const before = stepAcrossPaste(draft, between, -1);
  for (const [inputType, text, offset] of [
    ["deleteContentBackward", "Log:X", 4],
    ["deleteContentForward", "Log: ", 5],
  ]) {
    for (const [caret, prefix, suffix] of [
      [before, "", "[log][extra]"],
      [between, "[log]", "[extra]"],
      [second.caret, "[log][extra]", ""],
    ]) {
      const deleted = editComposerText(draft, text, offset, { start: 5, end: 5, inputType }, caret);
      const nextText = text.slice(0, offset) + "next" + text.slice(offset);
      const typed = editComposerText(deleted.draft, nextText, offset + 4, { start: offset, end: offset }, deleted.caret);
      assert.equal(composerMessage(typed.draft), text.slice(0, offset) + prefix + "next" + suffix + text.slice(offset));
    }
  }
});

function navigation(key, start, end = start, modifiers = {}) {
  return composerNavigation({ key, shiftKey: false, ctrlKey: false, metaKey: false, altKey: false, ...modifiers }, start, end);
}

test("plain horizontal arrows enter a boundary from the direction of travel and click placement resets to after its cards", () => {
  const first = collapsePaste({ ...emptyComposerDraft, text: "ab" }, 1, 1, "[first]");
  const { draft } = collapsePaste(first.draft, 1, 1, "[second]", first.caret);
  const before = placeComposerCaret(draft, 1, 1, { offset: 0 }, navigation("ArrowRight", 0));
  const between = stepAcrossPaste(draft, before, 1);
  const after = stepAcrossPaste(draft, between, 1);
  assert.equal(pasteBeforeCaret(draft, before), undefined);
  assert.equal(pasteBeforeCaret(draft, between).text, "[first]");
  assert.equal(pasteBeforeCaret(draft, after).text, "[second]");
  assert.equal(stepAcrossPaste(draft, after, 1), undefined);
  assert.deepEqual(stepAcrossPaste(draft, after, -1), between);
  assert.deepEqual(stepAcrossPaste(draft, between, -1), before);
  assert.equal(stepAcrossPaste(draft, before, -1), undefined);
  assert.deepEqual(placeComposerCaret(draft, 1, 1, { offset: 2 }, navigation("ArrowLeft", 2)), after);
  assert.deepEqual(placeComposerCaret(draft, 1, 1, before), before);
  assert.deepEqual(placeComposerCaret(draft, 1, 1, before, navigation("ArrowLeft", 1)), before);
  assert.deepEqual(placeComposerCaret(draft, 1, 1), after);
});

test("Home and End put the next insertion outside cards at the native line or document boundary", () => {
  const text = "Log: \nMore";
  const head = collapsePaste({ ...emptyComposerDraft, text }, 0, 0, "[head]");
  const middle = collapsePaste(head.draft, 5, 5, "[log]");
  const { draft } = collapsePaste(middle.draft, text.length, text.length, "[tail]");
  for (const [key, from, to, modifiers, expected] of [
    ["End", 0, 5, {}, "[head]Log: [log]!\nMore[tail]"],
    ["End", 5, 5, {}, "[head]Log: [log]!\nMore[tail]"],
    ["Home", 4, 0, {}, "![head]Log: [log]\nMore[tail]"],
    ["Home", 0, 0, {}, "![head]Log: [log]\nMore[tail]"],
    ["End", 1, text.length, { ctrlKey: true }, "[head]Log: [log]\nMore[tail]!"],
    ["Home", text.length, 0, { ctrlKey: true }, "![head]Log: [log]\nMore[tail]"],
  ]) {
    const previous = key === "End"
      ? placeComposerCaret(draft, from, from, null, navigation("Home", from))
      : { offset: from };
    const caret = placeComposerCaret(draft, to, to, previous, navigation(key, from, from, modifiers));
    const edited = editComposerText(draft, text.slice(0, to) + "!" + text.slice(to), to + 1, { start: to, end: to }, caret);
    assert.equal(composerMessage(edited.draft), expected);
  }
});

test("vertical moves and modified arrows do not infer card side from a changed numeric offset", () => {
  const first = collapsePaste({ ...emptyComposerDraft, text: "a\nb" }, 1, 1, "[upper]");
  const { draft } = collapsePaste(first.draft, 3, 3, "[lower]");
  assert.deepEqual(placeComposerCaret(draft, 3, 3, { offset: 1 }, navigation("ArrowDown", 1)), { offset: 3 });
  assert.deepEqual(placeComposerCaret(draft, 1, 1, { offset: 3 }, navigation("ArrowUp", 3)), { offset: 1 });
  assert.deepEqual(placeComposerCaret(draft, 3, 3, { offset: 1 }, navigation("ArrowRight", 1, 1, { ctrlKey: true })), { offset: 3 });
});

test("select-all uses the visible range and does not inherit a stale side for a card-only draft", () => {
  const first = collapsePaste({ ...emptyComposerDraft, text: "text" }, 0, 0, "[head]");
  const { draft } = collapsePaste(first.draft, 4, 4, "[tail]");
  const selected = placeComposerCaret(draft, 0, 4, null, navigation("a", 2, 2, { ctrlKey: true }));
  const replaced = editComposerText(draft, "new", 3, { start: 0, end: 4 }, selected);
  assert.equal(composerMessage(replaced.draft), "[head]new[tail]");

  const chipOnly = collapsePaste(emptyComposerDraft, 0, 0, "[only]").draft;
  const before = placeComposerCaret(chipOnly, 0, 0, null, navigation("Home", 0));
  const caret = placeComposerCaret(chipOnly, 0, 0, before, navigation("a", 0, 0, { metaKey: true }));
  const typed = editComposerText(chipOnly, "new", 3, { start: 0, end: 0 }, caret);
  assert.equal(composerMessage(typed.draft), "[only]new");
});
