import * as yaml from "js-yaml";
import type {
  SigmaRule,
  ParsedDetection,
  SelectionNode,
  FieldMatch,
  Cond,
} from "./types";

export function parseRule(text: string): SigmaRule {
  const doc = yaml.load(text) as SigmaRule;
  if (!doc || typeof doc !== "object" || !doc.detection) {
    throw new Error("Invalid Sigma rule: missing `detection` block.");
  }
  return doc;
}

// --- detection selections ---------------------------------------------------

function toArray<T>(v: T | T[]): T[] {
  return Array.isArray(v) ? v : [v];
}

function parseFieldKey(key: string): { field: string; modifiers: string[] } {
  const parts = key.split("|");
  return { field: parts[0], modifiers: parts.slice(1) };
}

// A selection value can be a map (field: value) or a list of maps/keywords.
function parseSelection(value: unknown): SelectionNode[] {
  // list form -> OR of entries; we flatten maps into matches and bare
  // strings into keywords. Each list entry that is a map = AND of its fields.
  if (Array.isArray(value)) {
    const nodes: SelectionNode[] = [];
    for (const entry of value) {
      if (entry && typeof entry === "object") {
        nodes.push(...parseMap(entry as Record<string, unknown>));
      } else {
        nodes.push({ kind: "keyword", values: [entry as string] });
      }
    }
    return nodes;
  }
  if (value && typeof value === "object") {
    return parseMap(value as Record<string, unknown>);
  }
  // scalar keyword
  return [{ kind: "keyword", values: [value as string] }];
}

function parseMap(map: Record<string, unknown>): SelectionNode[] {
  const out: SelectionNode[] = [];
  for (const [key, raw] of Object.entries(map)) {
    const { field, modifiers } = parseFieldKey(key);
    const match: FieldMatch = {
      kind: "match",
      field,
      modifiers,
      values: toArray(raw) as (string | number)[],
    };
    out.push(match);
  }
  return out;
}

// --- condition string -------------------------------------------------------
// Grammar: expr := term (('or') term)*
//          term := factor (('and') factor)*
//          factor := 'not' factor | '(' expr ')' | quantifier | ref
//          quantifier := ('1'|'all') 'of' (ident | 'them' | ident'*')

function tokenize(cond: string): string[] {
  return cond
    .replace(/\(/g, " ( ")
    .replace(/\)/g, " ) ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

export function parseCondition(cond: string): Cond {
  const tokens = tokenize(cond);
  let i = 0;

  const peek = () => tokens[i];
  const next = () => tokens[i++];

  function parseExpr(): Cond {
    let left = parseTerm();
    while (peek() && peek().toLowerCase() === "or") {
      next();
      left = { op: "or", left, right: parseTerm() };
    }
    return left;
  }

  function parseTerm(): Cond {
    let left = parseFactor();
    while (peek() && peek().toLowerCase() === "and") {
      next();
      left = { op: "and", left, right: parseFactor() };
    }
    return left;
  }

  function parseFactor(): Cond {
    const t = peek();
    if (t && t.toLowerCase() === "not") {
      next();
      return { op: "not", expr: parseFactor() };
    }
    if (t === "(") {
      next();
      const e = parseExpr();
      if (peek() === ")") next();
      return e;
    }
    if (t === "1" || t.toLowerCase() === "all") {
      const count = (next().toLowerCase() === "all" ? "all" : "1") as
        | "1"
        | "all";
      if (peek() && peek().toLowerCase() === "of") next();
      const pat = next(); // ident | them | ident*
      return { op: "quantifier", count, pattern: pat };
    }
    return { op: "ref", name: next() };
  }

  const result = parseExpr();
  return result;
}

// Expand quantifiers ("1 of selection_*", "all of them") into and/or trees
// over the concrete selection names.
export function expandQuantifiers(
  cond: Cond,
  selectionNames: string[]
): Cond {
  const walk = (c: Cond): Cond => {
    switch (c.op) {
      case "and":
        return { op: "and", left: walk(c.left), right: walk(c.right) };
      case "or":
        return { op: "or", left: walk(c.left), right: walk(c.right) };
      case "not":
        return { op: "not", expr: walk(c.expr) };
      case "quantifier": {
        const matches =
          c.pattern === "them"
            ? selectionNames
            : selectionNames.filter((n) =>
                c.pattern.endsWith("*")
                  ? n.startsWith(c.pattern.slice(0, -1))
                  : n === c.pattern
              );
        if (matches.length === 0) {
          throw new Error(`Condition references unknown selection: ${c.pattern}`);
        }
        const combine = c.count === "all" ? "and" : "or";
        return matches
          .map((n) => ({ op: "ref", name: n } as Cond))
          .reduce((a, b) => ({ op: combine, left: a, right: b } as Cond));
      }
      default:
        return c;
    }
  };
  return walk(cond);
}

export function parseDetection(rule: SigmaRule): ParsedDetection {
  const detection = rule.detection;
  const selections: Record<string, SelectionNode[]> = {};
  let conditionStr = "";

  for (const [key, val] of Object.entries(detection)) {
    if (key === "condition") {
      conditionStr = Array.isArray(val) ? val.join(" or ") : String(val);
      continue;
    }
    if (key === "timeframe") continue;
    selections[key] = parseSelection(val);
  }

  if (!conditionStr) {
    throw new Error("Detection block missing `condition`.");
  }

  const rawCond = parseCondition(conditionStr);
  const condition = expandQuantifiers(rawCond, Object.keys(selections));
  return { selections, condition };
}
