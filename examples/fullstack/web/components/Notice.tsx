import { message } from "@/lib/messages";
import { Icon } from "./Icon";

type Params = Record<string, string | string[] | undefined>;

/** Shows the message for ?error= or ?notice=, if it is one the app knows. */
export function Notice({ params }: { params: Params }) {
  const error = message(params.error);
  const notice = message(params.notice);
  if (error) {
    return (
      <p className="alert alert-error" role="alert">
        <Icon name="alert" />
        <span>{error}</span>
      </p>
    );
  }
  if (notice) {
    return (
      <p className="alert alert-info" role="status">
        <Icon name="info" />
        <span>{notice}</span>
      </p>
    );
  }
  return null;
}
