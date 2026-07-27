import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { convert } from "../src/lib";

const here = dirname(fileURLToPath(import.meta.url));
const rule = (name: string) =>
  readFileSync(join(here, "rules", name), "utf8");

describe("sigma -> KQL (sentinel)", () => {
  it("simple endswith", () => {
    expect(convert(rule("whoami.yml"), "sentinel")).toBe(
      `DeviceProcessEvents\n| where FolderPath endswith "\\whoami.exe"`
    );
  });

  it("and / or / not with list values", () => {
    expect(convert(rule("encoded_powershell.yml"), "sentinel")).toBe(
      `DeviceProcessEvents\n| where (((FolderPath endswith "\\powershell.exe" or FolderPath endswith "\\pwsh.exe") and (ProcessCommandLine contains " -enc " or ProcessCommandLine contains " -EncodedCommand ")) and not (ProcessCommandLine contains "Get-Help"))`
    );
  });

  it("1 of selection_* expands to OR", () => {
    expect(convert(rule("quantifier.yml"), "sentinel")).toBe(
      `DeviceProcessEvents\n| where ((FolderPath endswith "\\net.exe" or FolderPath endswith "\\ipconfig.exe") or FolderPath endswith "\\systeminfo.exe")`
    );
  });
});

describe("sigma -> KQL (defender)", () => {
  it("same columns, defender table", () => {
    expect(convert(rule("whoami.yml"), "defender")).toBe(
      `DeviceProcessEvents\n| where FolderPath endswith "\\whoami.exe"`
    );
  });
});

describe("base64 modifiers", () => {
  it("KQL: base64offset expands to 3 candidates, base64 to one", () => {
    expect(convert(rule("base64_powershell.yml"), "sentinel")).toBe(
      `DeviceProcessEvents\n| where ((ProcessCommandLine contains "SUVY" or ProcessCommandLine contains "lFW" or ProcessCommandLine contains "JRV") or ProcessCommandLine contains "d2hvYW1pIC9wcml2")`
    );
  });

  it("SPL: base64 modifiers use wildcard contains", () => {
    expect(convert(rule("base64_powershell.yml"), "splunk")).toBe(
      `sourcetype=sysmon ((CommandLine="*SUVY*" OR CommandLine="*lFW*" OR CommandLine="*JRV*") OR CommandLine="*d2hvYW1pIC9wcml2*")`
    );
  });
});

describe("sigma -> SPL (splunk)", () => {
  it("simple endswith uses wildcard", () => {
    expect(convert(rule("whoami.yml"), "splunk")).toBe(
      `sourcetype=sysmon Image="*\\whoami.exe"`
    );
  });

  it("and / or / not", () => {
    expect(convert(rule("encoded_powershell.yml"), "splunk")).toBe(
      `sourcetype=sysmon (((Image="*\\powershell.exe" OR Image="*\\pwsh.exe") (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *")) NOT (CommandLine="*Get-Help*"))`
    );
  });
});
