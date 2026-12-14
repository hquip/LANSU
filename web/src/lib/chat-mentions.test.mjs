import assert from "node:assert/strict";
import test from "node:test";
import { activeMention, mentionSearch, mentionSelectionAction, mentionToken, selectedMentions } from "./chat-mentions.ts";
import {
  collapsePaste,
  composerMessage,
  editComposerText,
  emptyComposerDraft,
  pasteBeforeCaret,
  replaceComposerText,
} from "./composer-draft.ts";

function mentionAt(draft, caret) {
  return activeMention(draft.text, caret.offset, pasteBeforeCaret(draft, caret));
}

test("mention trigger supports Chinese and cursor placement without hijacking email", () => {
  assert.equal(activeMention("user@example.com", 16), null);
  assert.equal(activeMention("已选 @[漏洞#1 X]", 12), null);
  assert.deepEqual(activeMention("查看@漏洞 后面的文字", 5), { start: 2, end: 5, query: "漏洞" });
  assert.equal(activeMention("@漏洞\n下一行", 8), null);
});

test("mention triggers use only the supported query length before the caret", () => {
  const prefix = "中".repeat(100_000);
  const query = "字".repeat(220);
  const text = `${prefix}@${query}`;
  assert.deepEqual(activeMention(text, text.length), { start: prefix.length, end: text.length, query });
  assert.equal(activeMention(`${text}字`, text.length + 1), null);
});

test("a mention after a paste card uses the card's last character as its boundary", () => {
  const base = { ...emptyComposerDraft, text: "word@" };
  for (const ending of [" ", "\n"]) {
    const { draft } = collapsePaste(base, 4, 4, `pasted${ending}`);
    assert.deepEqual(mentionAt(draft, { offset: 5 }), { start: 4, end: 5, query: "" });
  }
  const { draft: withSpace } = collapsePaste(base, 4, 4, "first ");
  const { draft: both } = collapsePaste(withSpace, 4, 4, "second");
  assert.equal(mentionAt(both, { offset: 5 }), null);
});

test("a mention replacing text immediately before a card starts and can extend before the card", () => {
  const pasted = "log ".repeat(600);
  const { draft } = collapsePaste({ ...emptyComposerDraft, text: "Ask x" }, 5, 5, pasted);
  const trigger = editComposerText(draft, "Ask @", 5, { start: 4, end: 5 });
  assert.equal(trigger.draft.pastes[0].offset, 5);
  assert.deepEqual(mentionAt(trigger.draft, trigger.caret), { start: 4, end: 5, query: "" });

  const query = editComposerText(trigger.draft, "Ask @asset", 10, { start: 5, end: 5 }, trigger.caret);
  const active = mentionAt(query.draft, query.caret);
  assert.deepEqual(active, { start: 4, end: 10, query: "asset" });
  assert.equal(composerMessage(query.draft), `Ask @asset${pasted}`);

  const token = mentionToken({ kind: "asset", id: 1, label: "Asset", description: "" });
  const confirmed = replaceComposerText(query.draft, active.start, active.end, `${token} `);
  assert.equal(mentionAt(confirmed.draft, confirmed.caret), null);
  const offset = confirmed.caret.offset;
  const continuation = "about this log: ";
  const continued = editComposerText(
    confirmed.draft,
    `${confirmed.draft.text}${continuation}`,
    offset + continuation.length,
    { start: offset, end: offset },
    confirmed.caret,
  );
  assert.equal(composerMessage(continued.draft), `Ask ${token} ${continuation}${pasted}`);
});

test("mention queries and tokens cannot cross a collapsed paste", () => {
  const { draft } = collapsePaste({ ...emptyComposerDraft, text: "@asset example" }, 7, 7, "pasted");
  assert.equal(mentionAt(draft, { offset: draft.text.length }), null);

  const tokens = "@[资产#1 broken] @[IP#2]";
  const { draft: withPaste } = collapsePaste({ ...emptyComposerDraft, text: tokens }, 6, 6, "pasted");
  assert.deepEqual(selectedMentions(tokens, Infinity, withPaste.pastes), [
    { token: "@[IP#2]", label: "IP #2", start: tokens.indexOf("@[IP#2]") },
  ]);
});

test("incomplete mention tokens on a long line do not hide later valid lines", () => {
  const incomplete = "@[资产#1 ".repeat(20_000);
  const first = "@[漏洞#12 user@example.com]";
  const second = "@[IP#13]";
  const text = `${incomplete}\n${first} ${second}\n${incomplete}`;
  assert.deepEqual(selectedMentions(text).map(({ token }) => token), [first, second]);
  assert.deepEqual(selectedMentions(text, 1).map(({ token }) => token), [first]);
});

test("categories, Chinese aliases, IP and keyword search", () => {
  assert.equal(mentionSearch("").categories.length, 9);
  assert.equal(mentionSearch("漏").categories[0].kind, "finding");
  assert.equal(mentionSearch("漏洞").kind, "finding");
  assert.equal(mentionSearch("漏洞SQL注入").query, "SQL注入");
  assert.equal(mentionSearch("ip 192.0.2.1").kind, "ip");
  assert.equal(mentionSearch("接口 GET /api").query, "GET /api");
  assert.equal(mentionSearch("acme.com").kind, "");
});

test("mention confirmation only consumes Enter or Tab with a selectable result", () => {
  const enter = { key: "Enter", shiftKey: false, ctrlKey: false, metaKey: false };
  assert.equal(mentionSelectionAction(enter, 1, false), "select");
  assert.equal(mentionSelectionAction(enter, 0, false), "dismiss");
  assert.equal(mentionSelectionAction(enter, 0, true), "dismiss");
  assert.equal(mentionSelectionAction({ ...enter, key: "Tab" }, 0, false), "dismiss");
  assert.equal(mentionSelectionAction({ ...enter, shiftKey: true }, 1, false), null);
  assert.equal(mentionSelectionAction({ ...enter, ctrlKey: true }, 1, false), null);
  assert.equal(mentionSelectionAction({ ...enter, metaKey: true }, 1, false), null);
});

test("tokens roundtrip labels and removing one reference preserves its neighbors", () => {
  const first = mentionToken({ kind: "finding", id: 12, label: "标题[1]\n描述" });
  const second = mentionToken({ kind: "ip", id: 13, label: "192.0.2.1" });
  const value = `分析 ${first} 和 ${second}`;
  const selected = selectedMentions(value);
  assert.equal(selected.length, 2);
  assert.equal(selected[0].label, "漏洞 #12 · 标题（1） 描述");
  const next = value.slice(0, selected[0].start) + value.slice(selected[0].start + selected[0].token.length);
  assert.equal(selectedMentions(next)[0].token, second);
});
