import { useState, useMemo } from "react";
import { convert, unmappedFields, type Target } from "./lib";
import { EXAMPLES } from "./lib/rules";
import "./index.css";

type ViewTarget = Target | "all";

const TARGETS: { id: Target; label: string; lang: string; hue: string }[] = [
  { id: "sentinel", label: "Microsoft Sentinel", lang: "KQL", hue: "#58a6ff" },
  { id: "defender", label: "Defender XDR", lang: "KQL", hue: "#a371f7" },
  { id: "splunk", label: "Splunk", lang: "SPL", hue: "#7ee787" },
];

// Minimal token highlighter for KQL/SPL. Purely cosmetic; wraps recognizable
// tokens in spans. Operates on already-escaped text.
function highlight(query: string): string {
  const esc = query
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
  return esc
    .replace(/("(?:[^"\\]|\\.)*")/g, '<span class="tok-str">$1</span>')
    .replace(
      /\b(where|contains|startswith|endswith|matches|regex|and|or|not|sourcetype|has_any|ipv4_is_in_range|match)\b/gi,
      '<span class="tok-kw">$1</span>'
    )
    .replace(/(\|)/g, '<span class="tok-pipe">$1</span>');
}

function OutputCard({
  input,
  t,
}: {
  input: string;
  t: (typeof TARGETS)[number];
}) {
  const [copied, setCopied] = useState(false);
  const result = useMemo(() => {
    try {
      return {
        ok: true as const,
        q: convert(input, t.id),
        unmapped: unmappedFields(input, t.id),
      };
    } catch (e) {
      return { ok: false as const, err: (e as Error).message };
    }
  }, [input, t.id]);

  const copy = () => {
    if (result.ok) {
      navigator.clipboard.writeText(result.q);
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    }
  };

  return (
    <div className="card" style={{ ["--hue" as string]: t.hue }}>
      <div className="card-head">
        <span className="card-title">
          <span className="dot" />
          {t.label} <span className="lang">{t.lang}</span>
        </span>
        {result.ok && (
          <button onClick={copy} className={copied ? "copied" : ""}>
            {copied ? "✓ Copied" : "Copy"}
          </button>
        )}
      </div>
      {result.ok ? (
        <>
          <pre dangerouslySetInnerHTML={{ __html: highlight(result.q) }} />
          {result.unmapped.length > 0 && (
            <div className="warn">
              ⚠ Passthrough field{result.unmapped.length > 1 ? "s" : ""}:{" "}
              <code>{result.unmapped.join(", ")}</code> — no mapping for this
              target, emitted as-is.
            </div>
          )}
        </>
      ) : (
        <pre className="err">{result.err}</pre>
      )}
    </div>
  );
}

export default function App() {
  const [input, setInput] = useState(EXAMPLES[0].yaml);
  const [view, setView] = useState<ViewTarget>("all");
  const [activeChip, setActiveChip] = useState(EXAMPLES[0].id);

  const shown = view === "all" ? TARGETS : TARGETS.filter((t) => t.id === view);

  const loadExample = (id: string) => {
    const ex = EXAMPLES.find((e) => e.id === id);
    if (ex) {
      setInput(ex.yaml);
      setActiveChip(id);
    }
  };

  return (
    <div className="wrap">
      <header>
        <div className="badge">detection engineering · zero-backend</div>
        <h1>
          Sigma <span className="arrow">→</span> KQL <span className="sep">/</span>{" "}
          SPL
        </h1>
        <p>
          Paste a Sigma rule and get Microsoft Sentinel, Defender XDR, and
          Splunk queries — parsed into an AST, not string-templated. Everything
          runs in your browser; nothing is uploaded.
        </p>
      </header>

      <div className="chips">
        <span className="chips-label">Try:</span>
        {EXAMPLES.map((ex) => (
          <button
            key={ex.id}
            className={`chip ${activeChip === ex.id ? "active" : ""}`}
            onClick={() => loadExample(ex.id)}
            title={ex.blurb}
          >
            {ex.label}
          </button>
        ))}
      </div>

      <div className="toggle">
        <button
          className={view === "all" ? "on" : ""}
          onClick={() => setView("all")}
        >
          All targets
        </button>
        {TARGETS.map((t) => (
          <button
            key={t.id}
            className={view === t.id ? "on" : ""}
            onClick={() => setView(t.id)}
            style={{ ["--hue" as string]: t.hue }}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="grid">
        <div className="input-col">
          <label>Sigma rule (YAML)</label>
          <textarea
            spellCheck={false}
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              setActiveChip("");
            }}
          />
        </div>
        <div className={`output-col ${view === "all" ? "" : "single"}`}>
          {shown.map((t) => (
            <OutputCard key={t.id} input={input} t={t} />
          ))}
        </div>
      </div>

      <footer>
        <span>
          Supports selections, and/or/not, quantifiers, field modifiers, and
          base64 / base64offset (pySigma-accurate).
        </span>
        <a
          href="https://github.com/SigmaHQ/sigma"
          target="_blank"
          rel="noreferrer"
        >
          Sigma spec ↗
        </a>
      </footer>
    </div>
  );
}
