"use client";

import { useEffect, useState } from "react";
import { call, has } from "@/lib/api";
import { useApp } from "@/lib/context";

type Report = { notes: number; authors: { email: string; count: number }[] };

export function Reports() {
  const { viewer, fail, flash } = useApp();
  const [report, setReport] = useState<Report | null>(null);
  const editor = has(viewer?.roles, "editor");

  useEffect(() => {
    if (!viewer) return;
    if (!editor) return flash({ error: "Only editors can see reports." });
    void call<Report>("GET", "/bff/reports").then((r) => {
      if (r.ok) setReport(r.data);
      else if (r.code === "forbidden") flash({ error: "Only editors can see reports." });
      else fail(r.code, r.details);
    });
  }, [viewer, editor, fail, flash]);

  return (
    <>
      <header className="page-head">
        <h1>Reports</h1>
      </header>
      {report && (
        <section className="panel stack">
          <p>Notes: {report.notes}</p>
          <ul className="list" aria-label="Authors">
            {report.authors.map((a) => <li key={a.email}>{a.email}: {a.count}</li>)}
          </ul>
        </section>
      )}
    </>
  );
}
