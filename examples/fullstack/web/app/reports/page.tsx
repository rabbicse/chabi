import { api, type Report } from "@/lib/api";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { hasRole } from "@/lib/claims";

export default async function Reports() {
  const { session, claims } = await requireViewer("/reports");
  // The navigation hides this page from non-editors, but hiding a link is not
  // access control. The API is asked anyway and its decision is shown.
  const report = await api<Report>("GET", "/api/reports", session.accessToken);
  if (!report.ok && report.status === 401) sessionEnded();
  return (
    <section className="card">
      <h1>Reports</h1>
      {report.ok ? (
        <>
          <p className="stat"><strong>{report.data.total_notes}</strong> notes</p>
          <table className="table">
            <thead><tr><th>Author</th><th>Notes</th></tr></thead>
            <tbody>
              {Object.entries(report.data.notes_by_author).map(([author, count]) => (
                <tr key={author}><td>{author}</td><td>{count}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      ) : report.status === 403 ? (
        <div className="empty">
          <p>
            Reports are for the <code>editor</code> role. The notes API checked your token and answered <code>403</code>
            {hasRole(claims, "editor") ? "." : ", as expected for your roles."}
          </p>
        </div>
      ) : (
        <p className="alert alert-error">The notes API answered {report.status} ({report.code}).</p>
      )}
    </section>
  );
}
