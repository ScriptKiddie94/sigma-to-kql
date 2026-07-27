import type {
  ParsedDetection,
  Cond,
  SelectionNode,
  FieldMatch,
  Target,
} from "./types";
import { fieldMapFor, mapField } from "./fieldMaps";
import { base64Value, base64OffsetValues } from "./base64";

// Emits KQL for Microsoft Sentinel / Defender XDR advanced hunting.

function kqlString(v: string | number): string {
  if (typeof v === "number") return String(v);
  // KQL double-quoted strings treat backslashes literally; only escape quotes.
  return `"${String(v).replace(/"/g, '\\"')}"`;
}

function emitMatch(target: Target, m: FieldMatch): string {
  const col = mapField(target, m.field);
  const mods = m.modifiers.filter((x) => x !== "all");
  const isAll = m.modifiers.includes("all");

  // base64 modifiers rewrite the value(s) into their encoded form, then match
  // with `contains` (the encoded blob is a substring of the field).
  if (mods.includes("base64offset")) {
    const rest = mods.filter((x) => x !== "base64offset");
    const encoded = m.values.flatMap((v) => base64OffsetValues(v));
    const parts = encoded.map((e) => `${col} contains ${kqlString(e)}`);
    // extra modifiers after base64offset are unusual; ignore for now
    void rest;
    return parts.length === 1 ? parts[0] : `(${parts.join(" or ")})`;
  }
  if (mods.includes("base64")) {
    const encoded = m.values.map((v) => base64Value(v));
    const parts = encoded.map((e) => `${col} contains ${kqlString(e)}`);
    return parts.length === 1
      ? parts[0]
      : `(${parts.join(isAll ? " and " : " or ")})`;
  }

  const one = (val: string | number): string => {
    const mod = mods[0];
    switch (mod) {
      case "contains":
        return `${col} contains ${kqlString(val)}`;
      case "startswith":
        return `${col} startswith ${kqlString(val)}`;
      case "endswith":
        return `${col} endswith ${kqlString(val)}`;
      case "re":
        return `${col} matches regex ${kqlString(val)}`;
      case "cidr":
        return `ipv4_is_in_range(${col}, ${kqlString(val)})`;
      case "gt":
        return `${col} > ${val}`;
      case "gte":
        return `${col} >= ${val}`;
      case "lt":
        return `${col} < ${val}`;
      case "lte":
        return `${col} <= ${val}`;
      default:
        return `${col} =~ ${kqlString(val)}`; // case-insensitive equals
    }
  };

  if (m.values.length === 1) return one(m.values[0]);

  // multiple values: 'all' -> AND, otherwise OR
  const joined = m.values.map(one).join(isAll ? " and " : " or ");
  return `(${joined})`;
}

function emitKeyword(vals: (string | number)[]): string {
  // free-text search across the row
  const terms = vals.map((v) => `* contains ${kqlString(v)}`);
  return terms.length === 1 ? terms[0] : `(${terms.join(" or ")})`;
}

function emitNode(target: Target, node: SelectionNode): string {
  return node.kind === "keyword"
    ? emitKeyword(node.values)
    : emitMatch(target, node);
}

function emitSelection(target: Target, nodes: SelectionNode[]): string {
  // AND across fields within a selection
  const parts = nodes.map((n) => emitNode(target, n));
  return parts.length === 1 ? parts[0] : `(${parts.join(" and ")})`;
}

function emitCond(
  target: Target,
  cond: Cond,
  selections: Record<string, SelectionNode[]>
): string {
  switch (cond.op) {
    case "ref":
      return emitSelection(target, selections[cond.name]);
    case "and":
      return `(${emitCond(target, cond.left, selections)} and ${emitCond(
        target,
        cond.right,
        selections
      )})`;
    case "or":
      return `(${emitCond(target, cond.left, selections)} or ${emitCond(
        target,
        cond.right,
        selections
      )})`;
    case "not":
      return `not (${emitCond(target, cond.expr, selections)})`;
    default:
      throw new Error("Unexpanded quantifier reached emitter.");
  }
}

export function emitKql(det: ParsedDetection, target: Target): string {
  const map = fieldMapFor(target);
  const where = emitCond(target, det.condition, det.selections);
  return `${map.table}\n| where ${where}`;
}
