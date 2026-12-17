import { Link } from "react-router-dom";
import { SearchIcon } from "../components/icons";
import { EmptyState, Page } from "../components/ui";

export function NotFoundPage() {
  return (
    <Page title="Page not found">
      <EmptyState
        title="There is nothing at this address."
        icon={<SearchIcon />}
        action={
          <Link className="btn btn-primary" to="/">
            Go to Overview
          </Link>
        }
      >
        The link may be old, or the item may have been deleted. Press {navigator.platform.includes("Mac") ? "⌘K" : "Ctrl K"} to search.
      </EmptyState>
    </Page>
  );
}
