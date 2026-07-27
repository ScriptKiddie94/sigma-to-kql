// Core types shared across parser, condition resolver, and emitters.

export type Target = "sentinel" | "defender" | "splunk";

export interface SigmaRule {
  title?: string;
  id?: string;
  status?: string;
  logsource?: Record<string, string>;
  detection: Record<string, unknown>;
  [k: string]: unknown;
}

// A single field match, e.g. Image|endswith: \powershell.exe
export interface FieldMatch {
  kind: "match";
  field: string;
  modifiers: string[]; // ["endswith"], ["contains","all"], ["re"], ...
  values: (string | number)[];
}

// keywords: free-text search terms with no field
export interface Keyword {
  kind: "keyword";
  values: (string | number)[];
}

// A named selection block resolves to AND of its field matches.
export type SelectionNode = FieldMatch | Keyword;

// Condition expression tree (parsed from the `condition:` string).
export type Cond =
  | { op: "ref"; name: string }
  | { op: "and"; left: Cond; right: Cond }
  | { op: "or"; left: Cond; right: Cond }
  | { op: "not"; expr: Cond }
  // "1 of selection_*", "all of them", etc.
  | { op: "quantifier"; count: "1" | "all"; pattern: string };

export interface ParsedDetection {
  selections: Record<string, SelectionNode[]>; // name -> AND-ed matches
  condition: Cond;
}

export interface FieldMap {
  // table/source hint per target, plus field renames
  table?: string;
  fields: Record<string, string>;
}
