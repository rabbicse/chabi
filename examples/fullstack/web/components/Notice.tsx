import { message } from "@/lib/messages";

type Params = Record<string, string | string[] | undefined>;

/** Shows the message for ?error= or ?notice=, if it is one the app knows. */
export function Notice({ params }: { params: Params }) {
  const error = message(params.error);
  const notice = message(params.notice);
  if (error) return <p className="alert alert-error" role="alert">{error}</p>;
  if (notice) return <p className="alert alert-info" role="status">{notice}</p>;
  return null;
}
