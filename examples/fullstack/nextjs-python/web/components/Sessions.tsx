"use client";

import { useCallback, useEffect, useState } from "react";
import { call, type SessionItem } from "@/lib/api";
import { useApp } from "@/lib/context";

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.toLocaleString("en-GB", { timeZone: "UTC" })} UTC`;
}

export function SessionsPage() {
  const app = useApp();
  const [items, setItems] = useState<SessionItem[] | null>(null);
  const { fail, viewer } = app;

  const load = useCallback(async () => {
    const r = await call<{ items: SessionItem[] }>("GET", "/bff/sessions");
    if (r.ok) setItems(r.data.items);
    else fail(r.code, r.details);
  }, [fail]);

  useEffect(() => {
    if (viewer) void load();
  }, [viewer, load]);

  async function end(id: string) {
    app.flash({});
    const r = await call("DELETE", `/bff/sessions/${encodeURIComponent(id)}`);
    if (!r.ok) return app.fail(r.code, r.details);
    app.flash({ status: "Session ended." });
    await load();
  }

  return (
    <>
      <header className="page-head">
        <h1>Sessions</h1>
        <p>Each sign-in is a session. Ending one signs that browser out.</p>
      </header>
      <section className="panel">
        <ul className="list" aria-label="Sessions">
          {(items ?? []).map((s) => (
            <li key={s.id}>
              <div className="meta">
                <span>{s.user_agent || "unknown device"}</span>
                <span className="small">{s.ip} · {when(s.created_at)}</span>
              </div>
              {s.current ? (
                <span className="pill pill-ok">This browser</span>
              ) : (
                <button type="button" className="text-button danger" onClick={() => void end(s.id)}>End session</button>
              )}
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
