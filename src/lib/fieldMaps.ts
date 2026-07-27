import type { FieldMap, Target } from "./types";

// Minimal but real field maps. Sigma uses generic process-creation field names;
// each SIEM names its columns differently. These cover the common
// process_creation logsource. Extend per logsource as needed.

const sentinel: FieldMap = {
  table: "DeviceProcessEvents",
  fields: {
    Image: "FolderPath",
    OriginalFileName: "ProcessVersionInfoOriginalFileName",
    CommandLine: "ProcessCommandLine",
    ParentImage: "InitiatingProcessFolderPath",
    ParentCommandLine: "InitiatingProcessCommandLine",
    User: "AccountName",
    Hashes: "SHA256",
    TargetFilename: "FolderPath",
    DestinationIp: "RemoteIP",
    DestinationPort: "RemotePort",
  },
};

// Defender XDR (advanced hunting) shares many DeviceProcessEvents columns
// with Sentinel but is called out separately so users can diverge them.
const defender: FieldMap = {
  table: "DeviceProcessEvents",
  fields: {
    Image: "FolderPath",
    OriginalFileName: "ProcessVersionInfoOriginalFileName",
    CommandLine: "ProcessCommandLine",
    ParentImage: "InitiatingProcessFolderPath",
    ParentCommandLine: "InitiatingProcessCommandLine",
    User: "AccountName",
    Hashes: "SHA256",
    TargetFilename: "FolderPath",
    DestinationIp: "RemoteIP",
    DestinationPort: "RemotePort",
  },
};

// Splunk: field names left mostly as-is (Splunk sourcetypes vary widely).
// Only a few common Sysmon renames applied. table -> sourcetype hint.
const splunk: FieldMap = {
  table: "sysmon",
  fields: {
    Image: "Image",
    OriginalFileName: "OriginalFileName",
    CommandLine: "CommandLine",
    ParentImage: "ParentImage",
    ParentCommandLine: "ParentCommandLine",
    User: "User",
    Hashes: "Hashes",
    TargetFilename: "TargetFilename",
    DestinationIp: "DestinationIp",
    DestinationPort: "DestinationPort",
  },
};

const maps: Record<Target, FieldMap> = { sentinel, defender, splunk };

export function fieldMapFor(target: Target): FieldMap {
  return maps[target];
}

export function mapField(target: Target, field: string): string {
  const m = maps[target];
  return m.fields[field] ?? field;
}

// True if the field has an explicit mapping for the target (vs. passthrough).
export function isFieldMapped(target: Target, field: string): boolean {
  return field in maps[target].fields;
}
