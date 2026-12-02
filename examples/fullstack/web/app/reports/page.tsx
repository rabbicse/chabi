import { Icon } from "@/components/Icon";
import { api, type Report } from "@/lib/api";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { hasRole } from "@/lib/claims";

export default async function Reports() {
  const { session, claims } = await requireViewer("/reports");
  // The navigation hides this page from non-editors, but hiding a link is not
  // access control. The API is asked anyway and its decision is shown.
  const report = await api<Report>("GET", "/api/reports", session.accessToken);
  if (!report.ok && report.status === 401) sessionEnded();
  const authors = report.ok ? Object.entries(report.data.notes_by_author).sort((a, b) => b[1] - a[1]) : [];
  const total = report.ok ? report.data.total_notes : 0;
  return (
    <div className="page">
      <header className="page-head">
        <h1>Reports</h1>
        <p>
          Notes per author, from <code>GET /api/reports</code>. The notes API answers it only for the <code>editor</code> role.
        </p>
      </header>
      <section className="panel" aria-label="Notes per author">
        {report.ok ? (
          <>
            <p className="summary">
              <span><strong>{total}</strong>{total === 1 ? "note" : "notes"}</span>
              <span><strong>{authors.length}</strong>{authors.length === 1 ? "author" : "authors"}</span>
            </p>
            <div className="table-wrap">
              <table className="table table-reports">
                <thead>
                  <tr><th>Author</th><th className="num">Notes</th><th className="num">Share</th></tr>
                </thead>
                <tbody>
                  {authors.map(([author, count]) => (
                    <tr key={author}>
                      <td>{author}</td>
                      <td className="num">{count}</td>
                      <td className="num muted">{total ? Math.round((count / total) * 100) : 0}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : report.status === 403 ? (
          <div className="callout">
            <span className="callout-icon"><Icon name="lock" /></span>
            <div className="callout-body">
              <h3>Editors only</h3>
              <p>
                Reports are for the <code>editor</code> role. The notes API checked your token and answered <code>403</code>
                {hasRole(claims, "editor") ? "." : ", as expected for your roles."}
              </p>
            </div>
          </div>
        ) : (
          <p className="alert alert-error">
            <Icon name="alert" />
            <span>The notes API answered {report.status} ({report.code}).</span>
          </p>
        )}
      </section>
    </div>
  );
}
