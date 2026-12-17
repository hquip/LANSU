"use client";

import * as React from "react";

import { AtSignIcon, ChevronRightIcon, FileTextIcon, Loader2Icon, XIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { InputGroupTextarea } from "@/components/ui/input-group";
import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import {
  activeMention,
  type ChatMention,
  mentionKinds,
  mentionSearch,
  mentionSelectionAction,
  mentionToken,
  selectedMentions,
} from "@/lib/chat-mentions";
import {
  collapsePaste,
  type ComposerCaret,
  type ComposerDraft,
  type ComposerNavigation,
  type ComposerSelection,
  composerNavigation,
  editComposerText,
  expandPaste,
  pasteBeforeCaret,
  placeComposerCaret,
  removePaste,
  replaceComposerText,
  shouldCollapsePaste,
  stepAcrossPaste,
} from "@/lib/composer-draft";
import { cn } from "@/lib/utils";

type Props = Omit<React.ComponentProps<"textarea">, "value" | "onChange" | "ref"> & {
  draft: ComposerDraft;
  onDraftChange: (draft: ComposerDraft) => void;
  inputGroup?: boolean;
};

export function MentionTextarea({
  draft, onDraftChange, onKeyDown, onKeyUp, onClick, onBlur, onPaste, className, inputGroup, disabled, ...props
}: Props) {
  const value = draft.text;
  const textarea = React.useRef<HTMLTextAreaElement>(null);
  const inputSelection = React.useRef<ComposerSelection | undefined>(undefined);
  const navigation = React.useRef<ComposerNavigation | undefined>(undefined);
  const composing = React.useRef(false);
  const pendingKeyboardIndex = React.useRef<number | null>(null);
  const [cursor, setCursor] = React.useState<ComposerCaret | null>(null);
  const [dismissed, setDismissed] = React.useState(false);
  const [activeIndex, setActiveIndex] = React.useState(0);
  const [result, setResult] = React.useState<{
    key: string;
    items: ChatMention[];
    next_cursor?: string;
    error?: string;
    loadingMore?: boolean;
    pageError?: string;
  } | null>(null);
  const request = React.useRef<{ key: string; controller: AbortController; loadingMore: boolean } | null>(null);
  const listId = React.useId();
  const active = cursor === null ? null : activeMention(value, cursor.offset, pasteBeforeCaret(draft, cursor));
  const search = mentionSearch(active?.query ?? "");
  const open = !!active && !dismissed && !disabled;
  const categories = search.categories;
  const requestKey = open && !categories.length ? `${search.kind}:${search.query}` : "";
  const loading = !!requestKey && result?.key !== requestKey;
  const items = result?.key === requestKey ? result.items : [];
  const error = result?.key === requestKey ? result.error : undefined;
  const nextCursor = result?.key === requestKey ? result.next_cursor : undefined;
  const loadingMore = result?.key === requestKey && result.loadingMore;
  const pageError = result?.key === requestKey ? result.pageError : undefined;
  const count = categories.length || items.length;
  const longText = React.useMemo(() => shouldCollapsePaste(value), [value]);
  const selected = React.useMemo(
    () => selectedMentions(value, longText ? 10 : undefined, draft.pastes),
    [draft.pastes, longText, value],
  );

  React.useEffect(() => {
    const field = textarea.current;
    if (!field) return;
    const captureSelection = (event: InputEvent) => {
      const { selectionStart: start, selectionEnd: end } = field;
      const { inputType } = event;
      inputSelection.current = inputType.startsWith("history") ? undefined : { start, end, inputType };
    };
    field.addEventListener("beforeinput", captureSelection);
    return () => field.removeEventListener("beforeinput", captureSelection);
  }, [inputGroup]);

  React.useEffect(() => {
    if (!requestKey) return;
    setResult(null);
    const controller = new AbortController();
    request.current = { key: requestKey, controller, loadingMore: false };
    const timer = setTimeout(() => {
      api.chatMentions(search.kind, search.query, controller.signal).then(
        (page) => {
          if (!controller.signal.aborted) setResult({ key: requestKey, ...page });
        },
        (error: Error) => {
          if (!controller.signal.aborted) setResult({ key: requestKey, items: [], error: error.message });
        },
      );
    }, 180);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [requestKey, search.kind, search.query]);

  function loadMore() {
    const session = request.current;
    if (
      !nextCursor ||
      !session ||
      session.key !== requestKey ||
      session.controller.signal.aborted ||
      session.loadingMore
    )
      return;
    session.loadingMore = true;
    setResult((current) =>
      current?.key === requestKey ? { ...current, loadingMore: true, pageError: undefined } : current,
    );
    api
      .chatMentions(search.kind, search.query, session.controller.signal, nextCursor)
      .then(
        (page) => {
          if (session.controller.signal.aborted) return;
          setResult((current) => {
            if (current?.key !== session.key) return current;
            const seen = new Set(current.items.map((item) => `${item.kind}:${item.id}`));
            return {
              ...current,
              items: [...current.items, ...page.items.filter((item) => !seen.has(`${item.kind}:${item.id}`))],
              next_cursor: page.next_cursor,
              loadingMore: false,
            };
          });
        },
        (error: Error) => {
          if (!session.controller.signal.aborted)
            setResult((current) =>
              current?.key === session.key ? { ...current, loadingMore: false, pageError: error.message } : current,
            );
        },
      )
      .finally(() => {
        session.loadingMore = false;
      });
  }

  React.useEffect(() => {
    if (open) document.getElementById(`${listId}-${activeIndex}`)?.scrollIntoView({ block: "nearest" });
  }, [activeIndex, listId, open]);

  React.useEffect(() => {
    if (open && pendingKeyboardIndex.current !== null && pendingKeyboardIndex.current < count) {
      document.getElementById(`${listId}-${pendingKeyboardIndex.current}`)?.scrollIntoView({ block: "nearest" });
      pendingKeyboardIndex.current = null;
    }
  }, [count, listId, open]);

  function applyEdit(edit: { draft: ComposerDraft; caret: ComposerCaret | null }) {
    navigation.current = undefined;
    onDraftChange(edit.draft);
    setCursor(edit.caret);
  }

  function focusAt(caret: ComposerCaret) {
    requestAnimationFrame(() => {
      textarea.current?.focus();
      textarea.current?.setSelectionRange(caret.offset, caret.offset);
    });
  }

  function replaceActive(text: string, close: boolean) {
    if (!active) return;
    const edit = replaceComposerText(draft, active.start, active.end, text);
    applyEdit(edit);
    setDismissed(close);
    setActiveIndex(0);
    focusAt(edit.caret);
  }

  function choose(index: number) {
    if (categories[index]) replaceActive(`@${categories[index].label} `, false);
    else if (items[index]) replaceActive(`${mentionToken(items[index])} `, true);
  }

  function keyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (composing.current || event.nativeEvent.isComposing || event.keyCode === 229) return;
    if (open) {
      if (event.key === "Escape") {
        event.preventDefault();
        setDismissed(true);
        return;
      }
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        if (event.key === "ArrowDown" && count && activeIndex >= count - 1 && nextCursor) {
          pendingKeyboardIndex.current = count;
          setActiveIndex(count);
          loadMore();
          return;
        }
        if (count) setActiveIndex((index) => (index + (event.key === "ArrowDown" ? 1 : count - 1)) % count);
        return;
      }
      const selectionAction = mentionSelectionAction(event, count, loading);
      if (selectionAction === "select") {
        event.preventDefault();
        choose(Math.min(activeIndex, count - 1));
        return;
      }
      if (selectionAction === "dismiss") setDismissed(true);
    }
    onKeyDown?.(event);
    if (event.defaultPrevented) return;
    const { selectionStart, selectionEnd } = event.currentTarget;
    const move = composerNavigation(event, selectionStart, selectionEnd);
    if (!move) return;
    if (selectionStart === selectionEnd && (move.placement === "horizontal-left" || move.placement === "horizontal-right")) {
      const caret = placeComposerCaret(draft, selectionStart, selectionEnd, cursor, navigation.current);
      const next = stepAcrossPaste(draft, caret, move.placement === "horizontal-left" ? -1 : 1);
      if (next) {
        event.preventDefault();
        navigation.current = undefined;
        setCursor(next);
        setDismissed(false);
        setActiveIndex(0);
        return;
      }
    }
    navigation.current = move;
  }

  const Control = inputGroup ? InputGroupTextarea : Textarea;
  return (
    <div className="min-w-0 flex-1 self-stretch">
      {draft.pastes.length > 0 && (
        <div className="flex max-h-32 flex-wrap gap-1.5 overflow-y-auto px-1 py-1.5">
          {draft.pastes.map((paste) => (
            <div key={paste.id} className="flex w-64 max-w-full items-start gap-2 rounded-lg border bg-muted/50 p-2 text-xs">
              <FileTextIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium" title={paste.preview}>{paste.preview || "粘贴的文本"}</p>
                <button
                  type="button"
                  className="mt-0.5 inline-flex items-center text-muted-foreground underline hover:text-foreground disabled:opacity-50"
                  disabled={disabled}
                  onClick={() => {
                    const expanded = expandPaste(draft, paste.id);
                    if (!expanded) return;
                    applyEdit(expanded);
                    setDismissed(true);
                    focusAt(expanded.caret);
                  }}
                >
                  在文本框中显示 <ChevronRightIcon className="size-3" />
                </button>
              </div>
              <button
                type="button"
                className="shrink-0 rounded-sm text-muted-foreground hover:text-foreground disabled:opacity-50"
                aria-label={`移除粘贴文本 ${paste.preview}`.trimEnd()}
                disabled={disabled}
                onClick={() => applyEdit(removePaste(draft, paste.id, cursor))}
              >
                <XIcon className="size-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
      <Popover
        open={open}
        onOpenChange={(next) => {
          if (!next) setDismissed(true);
        }}
      >
        <PopoverAnchor asChild>
          <div>
            <Control
              {...props}
              ref={textarea}
              value={value}
              disabled={disabled}
              className={cn(className, longText && "field-sizing-fixed")}
              rows={longText ? 6 : props.rows}
              spellCheck={longText ? false : props.spellCheck}
              wrap={value.length > 100_000 ? "off" : props.wrap}
              aria-label={props["aria-label"] ?? "消息，输入 @ 引用记录"}
              aria-autocomplete="list"
              aria-controls={open ? listId : undefined}
              aria-expanded={open}
              aria-activedescendant={open && count ? `${listId}-${Math.min(activeIndex, count - 1)}` : undefined}
              onChange={(event) => {
                pendingKeyboardIndex.current = null;
                const selection = inputSelection.current;
                inputSelection.current = undefined;
                const { value: text, selectionStart } = event.currentTarget;
                const previous = selection && navigation.current
                  ? placeComposerCaret(draft, selection.start, selection.end, cursor, navigation.current)
                  : cursor ?? undefined;
                applyEdit(editComposerText(draft, text, selectionStart, selection, previous));
                setDismissed(false);
                setActiveIndex(0);
              }}
              onPaste={(event) => {
                onPaste?.(event);
                if (event.defaultPrevented || disabled || composing.current) return;
                const text = event.clipboardData.getData("text/plain");
                if (!shouldCollapsePaste(text)) return;
                event.preventDefault();
                const { selectionStart, selectionEnd } = event.currentTarget;
                const caret = placeComposerCaret(draft, selectionStart, selectionEnd, cursor, navigation.current);
                const edit = collapsePaste(draft, selectionStart, selectionEnd, text, caret);
                applyEdit(edit);
                setDismissed(true);
                focusAt(edit.caret);
              }}
              onSelect={(event) => {
                const { selectionStart, selectionEnd } = event.currentTarget;
                const move = navigation.current;
                setCursor((previous) => placeComposerCaret(draft, selectionStart, selectionEnd, previous, move));
              }}
              onKeyUp={(event) => {
                const move = navigation.current;
                if (move?.key === event.key) {
                  const { selectionStart, selectionEnd } = event.currentTarget;
                  navigation.current = undefined;
                  setCursor((previous) => placeComposerCaret(draft, selectionStart, selectionEnd, previous, move));
                }
                onKeyUp?.(event);
              }}
              onClick={(event) => {
                navigation.current = undefined;
                onClick?.(event);
                const { selectionStart, selectionEnd } = event.currentTarget;
                if (!event.defaultPrevented) setCursor(placeComposerCaret(draft, selectionStart, selectionEnd));
              }}
              onBlur={(event) => {
                navigation.current = undefined;
                onBlur?.(event);
              }}
              onCompositionStart={() => {
                composing.current = true;
              }}
              onCompositionEnd={() => {
                composing.current = false;
              }}
              onKeyDown={keyDown}
            />
          </div>
        </PopoverAnchor>
        <PopoverContent
          side="top"
          align="start"
          className="w-[min(28rem,calc(100vw-2rem))] gap-1 p-1.5"
          onOpenAutoFocus={(event) => event.preventDefault()}
          onCloseAutoFocus={(event) => event.preventDefault()}
          onInteractOutside={(event) => {
            if (event.target === textarea.current) event.preventDefault();
          }}
          aria-label="选择引用记录"
        >
          <div className="flex flex-wrap items-center justify-between gap-1 px-2 py-1 text-muted-foreground text-xs">
            <span>
              {categories.length
                ? "选择引用类型"
                : `搜索${mentionKinds.find((kind) => kind.kind === search.kind)?.label ?? "全部记录"}`}
            </span>
            <span className="hidden sm:inline">{!loading && count > 0 ? "↑↓ 选择 · Enter 确认 · Esc 关闭" : "Esc 关闭"}</span>
          </div>
          <div
            id={listId}
            role="listbox"
            aria-label="引用候选"
            className="max-h-[min(15rem,calc(var(--radix-popover-content-available-height)-2.5rem))] overflow-y-auto"
            onScroll={(event) => {
              const list = event.currentTarget;
              if (list.scrollHeight - list.scrollTop - list.clientHeight < 64) loadMore();
            }}
          >
            {categories.map((kind, index) => (
              <button
                key={kind.kind}
                id={`${listId}-${index}`}
                type="button"
                role="option"
                aria-selected={activeIndex === index}
                className={cn(
                  "flex w-full items-center gap-2 rounded-md px-2 py-2 text-left text-sm hover:bg-accent",
                  activeIndex === index && "bg-accent",
                )}
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => choose(index)}
              >
                <AtSignIcon className="size-4 text-muted-foreground" />
                <span>{kind.label}</span>
                <ChevronRightIcon className="ml-auto size-4 text-muted-foreground" />
              </button>
            ))}
            {!categories.length && loading && (
              <div role="status" className="flex items-center gap-2 p-3 text-muted-foreground text-sm">
                <Loader2Icon className="size-4 animate-spin" />
                搜索中…
              </div>
            )}
            {!categories.length && !loading && error && (
              <div role="alert" className="p-3 text-destructive text-sm">
                搜索失败：{error}。请重新输入重试。
              </div>
            )}
            {!categories.length && !loading && !error && !items.length && (
              <div role="status" className="p-3 text-muted-foreground text-sm">
                没有匹配记录，请更换名称、地址或 ID
              </div>
            )}
            {items.map((item, index) => (
              <button
                key={`${item.kind}:${item.id}`}
                id={`${listId}-${index}`}
                type="button"
                role="option"
                aria-selected={activeIndex === index}
                className={cn(
                  "flex w-full flex-col gap-0.5 rounded-md px-2 py-2 text-left hover:bg-accent",
                  activeIndex === index && "bg-accent",
                )}
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => choose(index)}
              >
                <span className="flex w-full items-center gap-2">
                  <Badge variant="outline">{mentionKinds.find((kind) => kind.kind === item.kind)?.label}</Badge>
                  <span className="truncate text-sm">{item.label}</span>
                  <span className="ml-auto shrink-0 text-muted-foreground text-xs">#{item.id}</span>
                </span>
                <span className="w-full truncate text-muted-foreground text-xs">{item.description}</span>
              </button>
            ))}
          </div>
          {!categories.length && (
            <p className="px-2 py-1 text-muted-foreground text-xs">
              {loadingMore && <span role="status">正在加载更多…</span>}
              {!loadingMore && nextCursor && (
                <button type="button" onMouseDown={(event) => event.preventDefault()} onClick={loadMore}>
                  {pageError ? "加载失败，点击重试" : `已显示 ${items.length} 条，向下滚动加载更多`}
                </button>
              )}
              {!loadingMore && !nextCursor && !loading && !error && items.length > 0 && `已显示全部 ${items.length} 条`}
              {!loadingMore &&
                !nextCursor &&
                (loading || !!error || items.length === 0) &&
                "输入名称、地址或 ID 搜索记录"}
            </p>
          )}
        </PopoverContent>
      </Popover>
      {selected.length > 0 && (
        <div className="flex flex-wrap items-center gap-1 px-1 pt-1">
          {selected.map((item) => (
            <Badge key={item.start} variant="secondary" className="max-w-full gap-1">
              <span className="max-w-64 truncate" title={item.label.slice(0, 200)}>
                {item.label.slice(0, 200)}
              </span>
              <button
                type="button"
                disabled={disabled}
                aria-label={`移除引用 ${item.label.slice(0, 200)}`}
                onClick={() => {
                  onDraftChange(replaceComposerText(draft, item.start, item.start + item.token.length, "").draft);
                  setCursor(null);
                }}
              >
                <XIcon className="size-3" />
              </button>
            </Badge>
          ))}
          <span className="text-muted-foreground text-xs">发送时读取最新详情 · 最多 10 条</span>
        </div>
      )}
    </div>
  );
}
