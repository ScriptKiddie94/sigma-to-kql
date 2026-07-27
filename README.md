# Sigma → KQL / SPL Converter

A deterministic converter that turns [Sigma](https://github.com/SigmaHQ/sigma) detection rules into ready-to-run queries for **Microsoft Sentinel**, **Microsoft Defender XDR**, and **Splunk** — no LLM, no API keys, no data leaving the browser.

It parses each rule into an abstract syntax tree (YAML → Sigma AST → normalized condition tree) and emits per-target queries from a pluggable backend, so the same rule compiles to KQL and SPL from a single source of truth.

**[▶ Live demo](https://YOUR_USERNAME.github.io/sigma-to-kql/)** · paste a rule, get three queries.

## Why this exists

Detection engineers maintain rules in Sigma's vendor-neutral format but have to hand-translate them into each SIEM's query language. That's error-prone busywork. This tool does the translation deterministically and shows its work, so you can eyeball correctness instead of trusting a black box.

## How it works

```
YAML rule
   |  js-yaml
   v
Sigma AST --> detection resolver --> condition tree (and/or/not, quantifiers)
                                          |
                        +-----------------+-----------------+
                        v                 v                 v
                  KQL emitter        KQL emitter        SPL emitter
                  (Sentinel)         (Defender)         (Splunk)
```

The parser and condition resolver are shared; only the emitter and field map differ per target. Adding a new backend (e.g. Elastic ES|QL) means writing one emitter and one field map — the parser doesn't change.

## Feature coverage

| Sigma feature | Sentinel / Defender (KQL) | Splunk (SPL) |
|---|---|---|
| Simple `field: value` selection | yes (`=~`) | yes (`field=value`) |
| List values (implicit OR) | yes | yes |
| `contains` / `startswith` / `endswith` | operators | wildcards |
| `re` (regex) | `matches regex` | `match()` |
| `base64` | encoded `contains` | encoded wildcard |
| `base64offset` (3 offsets) | OR of candidates | OR of candidates |
| `cidr` | `ipv4_is_in_range` | passthrough |
| Numeric `gt` / `gte` / `lt` / `lte` | yes | yes |
| `all` modifier (AND across values) | yes | yes |
| `keywords` (free-text) | `* contains` | bare term |
| condition: `and` / `or` / `not` / parens | yes | yes |
| Quantifiers: `1 of x_*`, `all of them` | yes | yes |
| Field mapping per target | yes | yes |

`base64offset` output matches [pySigma](https://github.com/SigmaHQ/pySigma) byte-for-byte (space filler, fixed trim offsets), so encoded-payload rules translate identically to the reference implementation.

## Known limitations

Honesty over hype — this is a portfolio project, not a production Sigma backend:

- Field maps cover the `process_creation` logsource well; other logsources fall back to passthrough field names. Extend `src/lib/fieldMaps.ts` per logsource.
- Splunk `cidr` is passed through rather than expanded to a CIDR match.
- Aggregation conditions (`count() by ...`) are out of scope.
- One rule at a time; no rule-collection / correlation support.

For production translation at scale, use [pySigma](https://github.com/SigmaHQ/pySigma). This project exists to demonstrate the compiler design and detection-engineering fundamentals.

## Run locally

```bash
npm install
npm run dev        # local dev server
npm test           # golden-file tests across all three targets
npm run build      # production build
```

## Use as a library

```ts
import { convert, convertAll } from "./src/lib";

convert(sigmaYaml, "sentinel");   // KQL string
convert(sigmaYaml, "splunk");     // SPL string
convertAll(sigmaYaml);            // [{ target, query }, ...] for all three
```

## Project layout

```
src/lib/
  types.ts        shared AST + target types
  parser.ts       YAML -> AST, condition-string grammar, quantifier expansion
  fieldMaps.ts    Sigma field -> SIEM column, per target
  emitKql.ts      AST -> KQL (Sentinel / Defender)
  emitSpl.ts      AST -> SPL (Splunk)
  index.ts        convert() / convertAll() public API
test/
  rules/          real Sigma rules
  convert.test.ts golden-file assertions
```

## License

MIT
