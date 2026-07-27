// Curated example rules for the UI chips. Real detection patterns, trimmed to
// showcase different converter features (quantifiers, base64, and/or/not).

export interface Example {
  id: string;
  label: string;
  blurb: string;
  yaml: string;
}

export const EXAMPLES: Example[] = [
  {
    id: "encoded-ps",
    label: "Encoded PowerShell",
    blurb: "and / or / not with a filter",
    yaml: `title: Suspicious Encoded PowerShell Command Line
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\\\\powershell.exe'
      - '\\\\pwsh.exe'
  selection_enc:
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  filter:
    CommandLine|contains: 'Get-Help'
  condition: (selection_img and selection_enc) and not filter
`,
  },
  {
    id: "recon",
    label: "Recon Commands",
    blurb: "1 of selection_* quantifier",
    yaml: `title: Local Recon Command Execution
logsource:
  category: process_creation
  product: windows
detection:
  selection_net:
    Image|endswith: '\\\\net.exe'
  selection_ipconfig:
    Image|endswith: '\\\\ipconfig.exe'
  selection_systeminfo:
    Image|endswith: '\\\\systeminfo.exe'
  condition: 1 of selection_*
`,
  },
  {
    id: "b64-iex",
    label: "Base64 Download Cradle",
    blurb: "base64offset expansion",
    yaml: `title: Encoded IEX Download Cradle
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|base64offset|contains: 'IEX'
  condition: selection
`,
  },
  {
    id: "psexec",
    label: "PsExec Lateral Movement",
    blurb: "multiple fields, one selection",
    yaml: `title: PsExec Service Execution
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\PSEXESVC.exe'
    User: 'NT AUTHORITY\\\\SYSTEM'
  condition: selection
`,
  },
];
