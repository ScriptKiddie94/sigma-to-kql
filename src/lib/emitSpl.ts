import type { ParsedDetection, Cond, SelectionNode, FieldMatch } from "./types";
import { fieldMapFor, mapField } from "./fieldMaps";
import { base64Value, base64OffsetValues } from "./base64";

// Emits Splunk SPL. Splunk matching is substring-by-default with wildcards,
// so contains/startswith/endswith map to "*" placement.

const TARGET = "splunk" as const;

function splVal(v: string | number): string {
  if (typeof v === "number") return String(v);
  return `"${String(v).replace(/"/g, '\\"')}"`;
}

function emitMatch(m: FieldMatch): string {
  const col = mapField(TARGET, m.field);
  const mods = m.modifiers.filter((x) => x !== "all");
  const isAll = m.modifiers.includes("all");
  const mod = mods[0];

  // base64 modifiers: encode value(s), then substring-match with wildcards.
  if (mods.includes("base64offset")) {
    const encoded = m.values.flatMap((v) => base64OffsetValues(v));
    const parts = encoded.map((e) => `${col}="*${e}*"`);
    return parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`;
  }
  if (mods.includes("base64")) {
    const encoded = m.values.map((v) => base64Value(v));
    const parts = encoded.map((e) => `${col}="*${e}*"`);
    return parts.length === 1
      ? parts[0]
      : `(${parts.join(isAll ? " " : " OR ")})`;
  }

  const one = (val: string | number): string => {
    const s = typeof val === "number" ? String(val) : String(val);
    switch (mod) {
      case "contains":
        return `${col}="*${s}*"`;
      case "startswith":
        return `${col}="${s}*"`;
      case "endswith":
        return `${col}="*${s}"`;
      case "re":
        // Splunk regex is inline-comparable via the `match()` eval on search
        // is not valid in base search; use field=/pattern/ style via `| regex`.
        // Represented here as a match() search-time expression.
        return `match(${col}, ${splVal(val)})`;
      case "gt":
        return `${col}>${s}`;
      case "gte":
        return `${col}>=${s}`;
      case "lt":
        return `${col}<${s}`;
      case "lte":
        return `${col}<=${s}`;
      default:
        return `${col}=${splVal(val)}`;
    }
  };

  if (m.values.length === 1) return one(m.values[0]);
  const joined = m.values.map(one).join(isAll ? " " : " OR ");
  return `(${joined})`;
}

function emitKeyword(vals: (string | number)[]): string {
  const terms = vals.map((v) => splVal(v));
  return terms.length === 1 ? terms[0] : `(${terms.join(" OR ")})`;
}

function emitNode(node: SelectionNode): string {
  return node.kind === "keyword" ? emitKeyword(node.values) : emitMatch(node);
}

function emitSelection(nodes: SelectionNode[]): string {
  // AND within a selection = space-separated in SPL
  const parts = nodes.map(emitNode);
  return parts.length === 1 ? parts[0] : `(${parts.join(" ")})`;
}

function emitCond(
  cond: Cond,
  selections: Record<string, SelectionNode[]>
): string {
  switch (cond.op) {
    case "ref":
      return emitSelection(selections[cond.name]);
    case "and":
      return `(${emitCond(cond.left, selections)} ${emitCond(
        cond.right,
        selections
      )})`;
    case "or":
      return `(${emitCond(cond.left, selections)} OR ${emitCond(
        cond.right,
        selections
      )})`;
    case "not":
      return `NOT (${emitCond(cond.expr, selections)})`;
    default:
      throw new Error("Unexpanded quantifier reached emitter.");
  }
}

export function emitSpl(det: ParsedDetection): string {
  const map = fieldMapFor(TARGET);
  const body = emitCond(det.condition, det.selections);
  return `sourcetype=${map.table} ${body}`;
}
