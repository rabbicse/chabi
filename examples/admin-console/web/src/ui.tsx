import { useCallback, useEffect, useId, useRef, useState } from "react";
import { call, withQuery, type List } from "./api";
import { useApp } from "./context";

/**
 * A cursor-paged list from the backend: the first page on load (and whenever
 * the path changes), then "Load more" with the answer's next_cursor.
 * A null path loads nothing.
 */
export function useList<T>(path: string | null, limit = 50) {
  const { fail } = useApp();
  const [items, setItems] = useState<T[] | null>(null);
  const [next, setNext] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const fetchPage = useCallback(async (cursor?: string) => {
    if (path === null) return;
    const [base, query] = path.split("?");
    const params: Record<string, string | undefined> = Object.fromEntries(new URLSearchParams(query ?? ""));
    setBusy(true);
    const r = await call<List<T>>("GET", withQuery(base, { ...params, limit: String(limit), cursor }));
    setBusy(false);
    if (!r.ok) {
      if (!cursor) setItems([]);
      return fail(r.code, r.details);
    }
    const page = r.data.data ?? [];
    setItems((old) => (cursor && old ? [...old, ...page] : page));
    setNext(r.data.meta?.pagination?.next_cursor || undefined);
  }, [path, limit, fail]);

  useEffect(() => {
    setItems(null);
    setNext(undefined);
    void fetchPage();
  }, [fetchPage]);

  return {
    items,
    busy,
    more: next !== undefined,
    loadMore: () => void fetchPage(next),
    reload: () => fetchPage(),
  };
}

/** Every page of a list, for pickers (all roles, all permissions). */
export async function fetchAll<T>(path: string): Promise<{ ok: true; items: T[] } | { ok: false; code: string }> {
  const items: T[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < 50; i++) {
    const r = await call<List<T>>("GET", withQuery(path, { limit: "100", cursor }));
    if (!r.ok) return { ok: false, code: r.code };
    items.push(...(r.data.data ?? []));
    cursor = r.data.meta?.pagination?.next_cursor || undefined;
    if (!cursor) break;
  }
  return { ok: true, items };
}

export function LoadMore(props: { more: boolean; busy: boolean; onClick: () => void }) {
  if (!props.more) return null;
  return (
    <div className="load-more">
      <button type="button" className="button button-secondary button-small" disabled={props.busy} onClick={props.onClick}>
        Load more
      </button>
    </div>
  );
}

/**
 * A modal confirmation. It is opened as soon as it is rendered; the parent
 * renders it while a confirmation is pending. Escape or Cancel calls onCancel.
 */
export function Confirm(props: {
  title: string;
  children: React.ReactNode;
  confirmLabel: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    return () => d?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        props.onCancel();
      }}
    >
      <h2 id={titleId}>{props.title}</h2>
      <div className="dialog-body">{props.children}</div>
      <div className="dialog-actions">
        <button type="button" className="button button-secondary" onClick={props.onCancel} autoFocus>Cancel</button>
        <button type="button" className="button button-danger" onClick={props.onConfirm}>{props.confirmLabel}</button>
      </div>
    </dialog>
  );
}

/** A shell command shown for copying, never run by the console. */
export function Cli(props: { title: string; children: React.ReactNode; command: string }) {
  return (
    <section className="panel cli-box" aria-label={props.title}>
      <h2>{props.title}</h2>
      <div className="cli-text">{props.children}</div>
      <pre className="cli"><code>{props.command}</code></pre>
    </section>
  );
}

/** What a detail page shows when its first request failed; the alert says why. */
export function LoadFailed(props: { children: React.ReactNode; retry: () => void }) {
  const { flash } = useApp();
  return (
    <section className="panel">
      <p className="muted">{props.children}</p>
      <div className="actions-row">
        <button type="button" className="button button-secondary" onClick={() => {
          flash({});
          props.retry();
        }}>Try again</button>
      </div>
    </section>
  );
}

export function Empty(props: { children: React.ReactNode }) {
  return <p className="empty">{props.children}</p>;
}

export function StatusPill({ status }: { status: string | undefined }) {
  return <span className={status === "active" ? "pill pill-ok" : "pill pill-neutral"}>{status === "active" ? "Active" : "Disabled"}</span>;
}
