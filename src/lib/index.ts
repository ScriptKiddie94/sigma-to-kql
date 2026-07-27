import { parseRule, parseDetection } from "./parser";
import { emitKql } from "./emitKql";
import { emitSpl } from "./emitSpl";
import { isFieldMapped } from "./fieldMaps";
import type { Target, ParsedDetection } from "./types";

export type { Target } from "./types";

export interface ConvertResult {
  target: Target;
  query: string;
}

function collectFields(det: ParsedDetection): string[] {
  const fields = new Set<string>();
  for (const nodes of Object.values(det.selections)) {
    for (const n of nodes) {
      if (n.kind === "match") fields.add(n.field);
    }
  }
  return [...fields];
}

// Fields present in the rule that have no explicit mapping for the target
// (they pass through unchanged). Used by the UI to surface an honest warning.
export function unmappedFields(sigmaYaml: string, target: Target): string[] {
  const det = parseDetection(parseRule(sigmaYaml));
  return collectFields(det).filter((f) => !isFieldMapped(target, f));
}

export function convert(sigmaYaml: string, target: Target): string {
  const rule = parseRule(sigmaYaml);
  const det = parseDetection(rule);
  if (target === "splunk") return emitSpl(det);
  return emitKql(det, target); // sentinel | defender
}

export function convertAll(sigmaYaml: string): ConvertResult[] {
  const targets: Target[] = ["sentinel", "defender", "splunk"];
  return targets.map((t) => ({ target: t, query: convert(sigmaYaml, t) }));
}

export { parseRule, parseDetection };
