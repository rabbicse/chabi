import { useState, type FormEvent } from "react";
import { when, withQuery, type AuditEvent } from "../api";
import { useApp } from "../context";
import { Empty, LoadMore, useList } from "../ui";

export function Audit() {
  const app = useApp();
  const [filter, setFilter] = useState({ type: "", actor_id: "" });
  const list = useList<AuditEvent>(withQuery("/bff/audit-events", filter));

  function search(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    app.flash({});
    setFilter({ type: String(form.get("type") ?? "").trim(), actor_id: String(form.get("actor_id") ?? "").trim() });
  }

  return (
    <>
      <header className="page-head">
        <h1>Audit log</h1>
        <p>Security events in this tenant, newest first. Read-only.</p>
      </header>

      <section className="panel">
        <form className="filters" onSubmit={search} role="search" aria-label="Filter events">
          <label className="field">
            <span className="field-label">Event type</span>
            <input name="type" defaultValue={filter.type} placeholder="user.login.failed" autoComplete="off" />
          </label>
          <label className="field">
            <span className="field-label">Actor ID</span>
            <input name="actor_id" defaultValue={filter.actor_id} autoComplete="off" />
          </label>
          <button type="submit" className="button button-secondary">Filter</button>
        </form>

        {list.items === null ? <p className="muted">Loading…</p> : list.items.length === 0 ? <Empty>No events match.</Empty> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>Target</th><th>Details</th></tr></thead>
              <tbody>
                {list.items.map((ev) => (
                  <tr key={ev.id}>
                    <td className="cell-main nowrap">{when(ev.created_at)}</td>
                    <td data-label="Event"><code>{ev.type}</code></td>
                    <td data-label="Actor">
                      <span className="small">{ev.actor_type ?? ""}</span>
                      {ev.actor_id && <code className="wrap block">{ev.actor_id}</code>}
                    </td>
                    <td data-label="Target">{ev.target_id && <code className="wrap">{ev.target_id}</code>}</td>
                    <td data-label="Details">
                      <span className="small wrap">
                        {[ev.ip ? `ip ${ev.ip}` : "", ...Object.entries(ev.metadata ?? {}).map(([k, v]) => `${k}: ${v}`)].filter(Boolean).join(" · ")}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <LoadMore more={list.more} busy={list.busy} onClick={list.loadMore} />
      </section>
    </>
  );
}
