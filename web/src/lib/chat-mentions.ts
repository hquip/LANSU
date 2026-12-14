export const mentionKinds = [
  { kind: "finding", label: "漏洞", alias: "finding" },
  { kind: "asset", label: "资产", alias: "asset" },
  { kind: "company", label: "企业", alias: "company" },
  { kind: "endpoint", label: "接口", alias: "api" },
  { kind: "ip", label: "IP", alias: "ip" },
  { kind: "app", label: "应用", alias: "app" },
  { kind: "root_domain", label: "域名", alias: "domain" },
  { kind: "subdomain", label: "子域名", alias: "subdomain" },
  { kind: "service", label: "服务", alias: "service" },
] as const;

export type MentionKind = (typeof mentionKinds)[number]["kind"];
export interface ChatMention {
  kind: MentionKind;
  id: number;
  label: string;
  description: string;
}

type PasteBoundary = { offset: number; text: string };

function pasteBefore(pastes: readonly PasteBoundary[], caret: number) {
  for (let i = pastes.length - 1; i >= 0; i--) {
    if (pastes[i].offset <= caret) return pastes[i];
  }
}

export function activeMention(value: string, caret: number, pastes: readonly PasteBoundary[] = []) {
  const boundary = pasteBefore(pastes, caret);
  const windowStart = Math.max(boundary?.offset ?? 0, caret - 221);
  const before = value.slice(windowStart, caret);
  const match = before.lastIndexOf("@");
  const start = match + windowStart;
  if (match < 0) return null;
  const preceding = start === boundary?.offset ? boundary.text.slice(-1) : value.slice(Math.max(0, start - 1), start);
  if (/[\w.+/-]/.test(preceding)) return null;
  const query = before.slice(match + 1);
  if (/[[\]\r\n@]/.test(query)) return null;
  return { start, end: caret, query };
}

export function mentionSearch(query: string) {
  const text = query.trimStart().toLowerCase();
  for (const item of mentionKinds) {
    for (const alias of [item.label.toLowerCase(), item.alias]) {
      if (text === alias || text.startsWith(`${alias} `) || (/[^a-z]/.test(alias) && text.startsWith(alias))) {
        return { kind: item.kind, query: query.trimStart().slice(alias.length).trim(), categories: [] };
      }
    }
  }
  const categories = mentionKinds.filter(
    (item) => item.label.toLowerCase().startsWith(text) || item.alias.startsWith(text),
  );
  return { kind: "" as const, query: query.trim(), categories };
}

export function mentionSelectionAction(
  { key, shiftKey, ctrlKey, metaKey }: { key: string; shiftKey: boolean; ctrlKey: boolean; metaKey: boolean },
  count: number,
  loading: boolean,
) {
  if ((key !== "Enter" && key !== "Tab") || shiftKey || ctrlKey || metaKey) return null;
  return !loading && count > 0 ? "select" : "dismiss";
}

export function mentionToken(item: ChatMention) {
  const kind = mentionKinds.find((entry) => entry.kind === item.kind)?.label ?? "资产";
  const label = item.label
    .replace(/[[\]]/g, (char) => (char === "[" ? "（" : "）"))
    .replace(/\s+/g, " ")
    .slice(0, 100);
  return `@[${kind}#${item.id} ${label}]`;
}

function* mentionsInSegment(value: string, offset: number) {
  const prefix = /@\[(漏洞|资产|企业|接口|IP|应用|域名|子域名|服务)#([0-9]+)( |\])/g;
  const terminator = /[\]\r\n]/g;
  while (true) {
    const match = prefix.exec(value);
    if (!match) break;
    let label = "";
    if (match[3] === " ") {
      terminator.lastIndex = prefix.lastIndex;
      const end = terminator.exec(value);
      if (!end) break;
      if (end[0] === "]") label = value.slice(prefix.lastIndex, end.index);
      prefix.lastIndex = terminator.lastIndex;
      if (end[0] !== "]") continue;
    }
    yield {
      token: value.slice(match.index, prefix.lastIndex),
      label: `${match[1]} #${match[2]}${label ? ` · ${label}` : ""}`,
      start: offset + match.index,
    };
  }
}

export function selectedMentions(value: string, limit = Infinity, pastes: readonly Pick<PasteBoundary, "offset">[] = []) {
  if (limit <= 0) return [];
  const items = [];
  let start = 0;
  for (const end of [...pastes.map((paste) => paste.offset), value.length]) {
    if (end === start) continue;
    for (const item of mentionsInSegment(value.slice(start, end), start)) {
      items.push(item);
      if (items.length >= limit) return items;
    }
    start = end;
  }
  return items;
}
