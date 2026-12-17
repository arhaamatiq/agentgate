import { ApiError } from "../api/client";

export interface SplitError {
  /** Messages for the form's own fields, keyed by field name. */
  fields: Record<string, string>;
  /** Whatever could not be pinned to a field; shown above the form's buttons. */
  general: unknown;
}

/**
 * Sort a failed write into per-field messages and a general one. `labels` maps
 * the form's field names to what the form calls them: the server answers with
 * fragments ("is required"), which only read as sentences next to that label.
 */
export function splitError(err: unknown, labels: Record<string, string>): SplitError {
  if (!err) return { fields: {}, general: undefined };
  if (err instanceof ApiError && err.status === 422) {
    const fields: Record<string, string> = {};
    for (const [name, label] of Object.entries(labels)) {
      const msg = err.fields[name];
      if (!msg) continue;
      const sentence = /^[a-z]/.test(msg) ? `${label} ${msg}` : msg;
      fields[name] = /[.!?]$/.test(sentence) ? sentence : `${sentence}.`;
    }
    if (Object.keys(fields).length > 0) return { fields, general: undefined };
  }
  return { fields: {}, general: err };
}

/** Replace a bare 409 with a sentence that says what to do about it. */
export function withConflictHint(err: unknown, hint: string): unknown {
  if (err instanceof ApiError && err.status === 409) return new ApiError(409, err.code, hint);
  return err;
}
