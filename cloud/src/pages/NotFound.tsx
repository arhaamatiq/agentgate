import { Link } from "react-router-dom";
import { EmptyState, Page } from "../components/ui";

export function NotFoundPage() {
  return (
    <Page title="Page not found">
      <EmptyState title="There is nothing at this address." action={<Link className="btn btn-primary" to="/">Go to Overview</Link>}>
        The link may be old, or the item may have been deleted.
      </EmptyState>
    </Page>
  );
}
