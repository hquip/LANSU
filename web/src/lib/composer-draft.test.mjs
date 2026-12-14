import assert from "node:assert/strict";
import test from "node:test";
import {
  collapsePaste,
  composerMessage,
  editComposerText,
  emptyComposerDraft,
  expandPaste,
  hasComposerText,
  removePaste,
  replaceComposerText,
  shouldCollapsePaste,
} from "./composer-draft.ts";

test("only long or multiline pastes collapse", () => {
  assert.equal(shouldCollapsePaste("简短文字\n"), false);
  assert.equal(shouldCollapsePaste("字".repeat(2000)), false);
  assert.equal(shouldCollapsePaste("字".repeat(2001)), true);
  assert.equal(shouldCollapsePaste("行\r\n".repeat(19)), false);
  assert.equal(shouldCollapsePaste("行\r\n".repeat(20)), true);
});

test("paste replaces the selected range without putting its content in the textarea", () => {
  const draft = collapsePaste({ ...emptyComposerDraft, text: "before replace after" }, 7, 14, "第一行\r\n第二行");
  assert.equal(draft.text, "before  after");
  assert.equal(composerMessage(draft), "before 第一行\n第二行 after");
  assert.equal(composerMessage(removePaste(draft, draft.pastes[0].id)), draft.text);
  const onlyPaste = collapsePaste(emptyComposerDraft, 0, 0, "文本".repeat(2000));
  assert.equal(hasComposerText(onlyPaste), true);
  assert.ok(onlyPaste.pastes[0].preview.length < 100);
});

test("editing and expanding chips out of order keep the same message order", () => {
  const first = collapsePaste({ ...emptyComposerDraft, text: "aa end" }, 2, 2, " [first]");
  const both = collapsePaste(first, 2, 2, " [second]");
  const edited = editComposerText(editComposerText(both, "aaa end", 3), "aaa end!", 8);
  assert.equal(composerMessage(edited), "aa [first] [second]a end!");
  const { draft, caret } = expandPaste(edited, both.pastes[1].id);
  assert.equal(draft.text.slice(0, caret), "aa [second]");
  assert.equal(composerMessage(draft), composerMessage(edited));
  assert.equal(expandPaste(draft, both.pastes[0].id).draft.text, composerMessage(edited));
});

test("repeated visible text does not move a chip before an insertion made earlier", () => {
  const draft = collapsePaste({ ...emptyComposerDraft, text: "aaaa" }, 2, 2, "chip");
  assert.equal(composerMessage(editComposerText(draft, "aaaaa", 1)), "aaachipaa");
  assert.equal(composerMessage(editComposerText(draft, "aaa", 1)), "achipaa");
});

test("replacement keeps cards at the trailing boundary after the new text", () => {
  const base = { ...emptyComposerDraft, text: "old rest" };
  const withLeading = collapsePaste(base, 0, 0, "[leading]");
  const withInterior = collapsePaste(withLeading, 1, 1, "[interior]");
  const draft = collapsePaste(withInterior, 3, 3, "[trailing]");
  assert.equal(
    composerMessage(replaceComposerText(draft, 0, 3, "new")),
    "[leading][interior]new[trailing] rest",
  );
  assert.equal(
    composerMessage(editComposerText(draft, "older rest", 5, { start: 0, end: 3 })),
    "[leading][interior]older[trailing] rest",
  );
  assert.equal(
    composerMessage(collapsePaste(draft, 0, 3, "[paste]")),
    "[leading][interior][paste][trailing] rest",
  );
});
