// Microsoft Sentinel / Defender XDR KQL templates.
// These are STARTING TEMPLATES for hunting: review, scope and tune them before
// use. They are not validated detections. Indicators are refanged here (from
// iocs.json) and stay defanged everywhere in the UI.

// The address Sentinel fetches indicators from: wherever this copy of the site is published.
const SITE = ["localhost", "127.0.0.1"].includes(location.hostname)
  ? "https://paul-codes.github.io/threat-intel-dashboard/" : new URL(".", location.origin + location.pathname).href;

// KQL string literal: escape backslashes and double quotes.
const q = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const list = (values) => `dynamic([${values.map(q).join(", ")}])`;

function header(title, extra = []) {
  return [
    "// ===================================================================",
    `// Threat Intel Kit · ${title}`,
    "// STARTING TEMPLATE: review, scope and tune before use.",
    "// Not a validated detection. Check table/column availability in your",
    "// workspace; tables a connector doesn't populate are skipped (isfuzzy).",
    `// Generated ${new Date().toISOString().slice(0, 10)} from ${SITE}`,
    ...extra.map((l) => `// ${l}`),
    "// ===================================================================",
  ].join("\n");
}

export function cveExposureKql(cveIds, title = "CVE exposure") {
  if (!cveIds.length) return "";
  return [
    header(`${title}: which of our devices have these CVEs?`, [
      "Run in Microsoft Defender XDR advanced hunting (or Sentinel in the Defender",
      "portal): DeviceTvm* tables are not streamed to a Log Analytics workspace.",
    ]),
    `let cves = ${list(cveIds)};`,
    "DeviceTvmSoftwareVulnerabilities",
    "| where CveId in (cves)",
    "| summarize Devices = dcount(DeviceId), DeviceNames = make_set(DeviceName, 50),",
    "            Versions = make_set(SoftwareVersion, 20)",
    "    by CveId, SoftwareVendor, SoftwareName, VulnerabilitySeverityLevel, RecommendedSecurityUpdate",
    "| order by Devices desc",
  ].join("\n");
}

function split(iocs) {
  const g = { ip: [], domain: [], url: [], hash: [], email: [] };
  for (const i of iocs) (g[i.kind] ||= []).push(i);
  return g;
}

export function iocHuntKql(iocs, title = "IOC hunt", lookback = "14d") {
  if (!iocs.length) return "";
  const g = split(iocs);
  // Each section is a separate query (blank-line separated), self-contained so
  // you can click into one and press Run.
  const lb = `let lookback = ${lookback};`;
  const parts = [header(`${title}: hunt for ${iocs.length} indicators`, ["Each block below is a separate query: click into one and press Run."])];

  if (g.ip.length) {
    parts.push(
      "",
      "// ---- IP addresses: endpoint, firewall/proxy (CEF) and Entra ID sign-ins",
      lb,
      `let iocIPs = ${list(g.ip.map((i) => i.value))};`,
      "union isfuzzy=true",
      "    (DeviceNetworkEvents",
      "    | where TimeGenerated > ago(lookback) and RemoteIP in (iocIPs)",
      "    | project TimeGenerated, Table = \"DeviceNetworkEvents\", Indicator = RemoteIP, DeviceName,",
      "              Account = InitiatingProcessAccountName,",
      "              Detail = strcat(InitiatingProcessFileName, \" -> \", RemoteIP, \":\", RemotePort, \" \", ActionType)),",
      "    (CommonSecurityLog",
      "    | where TimeGenerated > ago(lookback) and (DestinationIP in (iocIPs) or SourceIP in (iocIPs))",
      "    | project TimeGenerated, Table = \"CommonSecurityLog\", Indicator = iff(DestinationIP in (iocIPs), DestinationIP, SourceIP),",
      "              DeviceName = Computer, Account = SourceUserName,",
      "              Detail = strcat(DeviceVendor, \" \", DeviceProduct, \" \", Activity, \" \", DeviceAction)),",
      "    (SigninLogs",
      "    | where TimeGenerated > ago(lookback) and IPAddress in (iocIPs)",
      "    | project TimeGenerated, Table = \"SigninLogs\", Indicator = IPAddress, DeviceName = \"\",",
      "              Account = UserPrincipalName, Detail = strcat(AppDisplayName, \" · result \", ResultType))",
      "| order by TimeGenerated desc",
    );
  }
  if (g.domain.length || g.url.length) {
    const domains = [...new Set([...g.domain.map((i) => i.value),
      ...g.url.map((i) => i.value.replace(/^https?:\/\//i, "").split(/[/:?#]/)[0].toLowerCase())])];
    parts.push(
      "",
      "// ---- Domains / URLs: endpoint, DNS, email links and proxy (CEF)",
      lb,
      `let iocDomains = ${list(domains)};`,
      `let iocUrls = ${list(g.url.map((i) => i.value))};`,
      "union isfuzzy=true",
      "    (DeviceNetworkEvents",
      "    | where TimeGenerated > ago(lookback) and isnotempty(RemoteUrl)",
      "    | where RemoteUrl has_any (iocDomains) or RemoteUrl in~ (iocUrls)",
      "    | project TimeGenerated, Table = \"DeviceNetworkEvents\", Indicator = RemoteUrl, DeviceName,",
      "              Account = InitiatingProcessAccountName, Detail = strcat(InitiatingProcessFileName, \" -> \", RemoteIP)),",
      "    (DnsEvents",
      "    | where TimeGenerated > ago(lookback) and Name has_any (iocDomains)",
      "    | project TimeGenerated, Table = \"DnsEvents\", Indicator = Name, DeviceName = Computer,",
      "              Account = \"\", Detail = strcat(\"client \", ClientIP, \" -> \", IPAddresses)),",
      "    (EmailUrlInfo",
      "    | where TimeGenerated > ago(lookback) and (UrlDomain in~ (iocDomains) or Url in~ (iocUrls))",
      "    | join kind=inner (EmailEvents",
      "        | where TimeGenerated > ago(lookback)",
      "        | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction)",
      "      on NetworkMessageId",
      "    | project TimeGenerated, Table = \"EmailUrlInfo\", Indicator = Url, DeviceName = \"\",",
      "              Account = RecipientEmailAddress,",
      "              Detail = strcat(\"from \", SenderFromAddress, \": \", Subject, \" [\", DeliveryAction, \"]\")),",
      "    (CommonSecurityLog",
      "    | where TimeGenerated > ago(lookback) and isnotempty(RequestURL)",
      "    | where RequestURL has_any (iocDomains) or RequestURL in~ (iocUrls)",
      "    | project TimeGenerated, Table = \"CommonSecurityLog\", Indicator = RequestURL, DeviceName = Computer,",
      "              Account = SourceUserName, Detail = strcat(DeviceVendor, \" \", DeviceProduct, \" \", DeviceAction))",
      "| order by TimeGenerated desc",
    );
  }
  if (g.hash.length) {
    const by = (sub) => g.hash.filter((i) => i.subtype === sub).map((i) => i.value);
    parts.push(
      "",
      "// ---- File hashes: endpoint file events",
      lb,
      `let sha256s = ${list(by("SHA-256"))};`,
      `let sha1s = ${list(by("SHA-1"))};`,
      `let md5s = ${list(by("MD5"))};`,
      "DeviceFileEvents",
      "| where TimeGenerated > ago(lookback)",
      "| where SHA256 in (sha256s) or SHA1 in (sha1s) or MD5 in (md5s)",
      "| project TimeGenerated, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5,",
      "          InitiatingProcessAccountName, InitiatingProcessFileName",
      "| order by TimeGenerated desc",
    );
  }
  if (g.email.length) {
    parts.push(
      "",
      "// ---- Sender addresses: email",
      lb,
      `let iocEmails = ${list(g.email.map((i) => i.value))};`,
      "EmailEvents",
      "| where TimeGenerated > ago(lookback)",
      "| where SenderFromAddress in~ (iocEmails) or SenderMailFromAddress in~ (iocEmails)",
      "| project TimeGenerated, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction, ThreatTypes",
      "| order by TimeGenerated desc",
    );
  }
  return parts.join("\n");
}

export function watchlistKql(lookback = "14d") {
  return [
    header("Hunt with the ThreatIntelKit_IOCs watchlist", [
      "First create a watchlist named ThreatIntelKit_IOCs from exports/ThreatIntelKit_IOCs.csv",
      "with Indicator as the search key.",
    ]),
    `let lookback = ${lookback};`,
    "let ioc = _GetWatchlist('ThreatIntelKit_IOCs')",
    "    | project Indicator = tostring(SearchKey), Type = tostring(Type), Actor = tostring(Actor), Malware = tostring(Malware);",
    "let ipIoc = ioc | where Type in (\"IPv4\", \"IPv6\");",
    "let hashIoc = ioc | where Type in (\"SHA-256\", \"SHA-1\", \"MD5\");",
    "let domIoc = ioc | where Type == \"Domain\";",
    "union isfuzzy=true",
    "    (DeviceNetworkEvents | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (ipIoc) on $left.RemoteIP == $right.Indicator",
    "     | project TimeGenerated, Table = \"DeviceNetworkEvents\", Indicator, Type, Actor, Malware, DeviceName),",
    "    (SigninLogs | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (ipIoc) on $left.IPAddress == $right.Indicator",
    "     | project TimeGenerated, Table = \"SigninLogs\", Indicator, Type, Actor, Malware, DeviceName = UserPrincipalName),",
    "    (DeviceFileEvents | where TimeGenerated > ago(lookback)",
    "     | extend Hashes = pack_array(SHA256, SHA1, MD5)",
    "     | mv-expand Indicator = Hashes to typeof(string)",
    "     | where isnotempty(Indicator)",
    "     | join kind=inner (hashIoc) on Indicator",
    "     | project TimeGenerated, Table = \"DeviceFileEvents\", Indicator, Type, Actor, Malware, DeviceName),",
    "    (DnsEvents | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (domIoc) on $left.Name == $right.Indicator",
    "     | project TimeGenerated, Table = \"DnsEvents\", Indicator, Type, Actor, Malware, DeviceName = Computer)",
    "| order by TimeGenerated desc",
  ].join("\n");
}

// Reads the published watchlist CSV straight from the site: no upload, always current.
export function externaldataKql(minConfidence = 60, lookback = "14d") {
  const src = [
    `let lookback = ${lookback};`,
    "let ioc = externaldata(Indicator:string, Type:string, Confidence:int, Role:string, FirstSeen:datetime,",
    "    LastSeen:datetime, ExpiresOn:datetime, Actor:string, Malware:string, Sources:string, SourceUrl:string)",
    `    [@"${SITE}exports/ThreatIntelKit_IOCs.csv"]`,
    "    with (format=\"csv\", ignoreFirstRecord=true)",
    `    | where Confidence >= ${minConfidence} and ExpiresOn > now();`,
  ];
  return [
    header("Hunt with the live Threat Intel Kit indicator feed (externaldata)", [
      "Reads exports/ThreatIntelKit_IOCs.csv directly from the public site each time it runs:",
      "no watchlist upload, and expired or low-confidence indicators are already left out.",
      "Your workspace must be able to reach github.io over HTTPS.",
    ]),
    ...src,
    "let ipIoc = ioc | where Type in (\"IPv4\", \"IPv6\");",
    "let hashIoc = ioc | where Type in (\"SHA-256\", \"SHA-1\", \"MD5\");",
    "let domIoc = ioc | where Type == \"Domain\";",
    "let urlIoc = ioc | where Type == \"URL\";",
    "union isfuzzy=true",
    "    (DeviceNetworkEvents | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (ipIoc) on $left.RemoteIP == $right.Indicator",
    "     | project TimeGenerated, Table = \"DeviceNetworkEvents\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName),",
    "    (CommonSecurityLog | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (ipIoc) on $left.DestinationIP == $right.Indicator",
    "     | project TimeGenerated, Table = \"CommonSecurityLog\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName = SourceIP),",
    "    (SigninLogs | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (ipIoc) on $left.IPAddress == $right.Indicator",
    "     | project TimeGenerated, Table = \"SigninLogs\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName = UserPrincipalName),",
    "    (DeviceFileEvents | where TimeGenerated > ago(lookback)",
    "     | extend Hashes = pack_array(SHA256, SHA1, MD5)",
    "     | mv-expand Indicator = Hashes to typeof(string)",
    "     | where isnotempty(Indicator)",
    "     | join kind=inner (hashIoc) on Indicator",
    "     | project TimeGenerated, Table = \"DeviceFileEvents\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName),",
    "    (DnsEvents | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (domIoc) on $left.Name == $right.Indicator",
    "     | project TimeGenerated, Table = \"DnsEvents\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName = Computer),",
    "    (DeviceNetworkEvents | where TimeGenerated > ago(lookback) and isnotempty(RemoteUrl)",
    "     | extend Host = tostring(parse_url(RemoteUrl).Host)",
    "     | join kind=inner (domIoc) on $left.Host == $right.Indicator",
    "     | project TimeGenerated, Table = \"DeviceNetworkEvents (URL host)\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName),",
    "    (EmailUrlInfo | where TimeGenerated > ago(lookback)",
    "     | join kind=inner (urlIoc) on $left.Url == $right.Indicator",
    "     | project TimeGenerated, Table = \"EmailUrlInfo\", Indicator, Type, Confidence, Role, Actor, Malware, DeviceName = NetworkMessageId)",
    "| order by Confidence desc, TimeGenerated desc",
  ].join("\n");
}

export function stixImportedKql() {
  return [
    header("Check the imported STIX indicators", [
      "After importing exports/threat-intel-kit.stix.json in Sentinel > Threat intelligence.",
    ]),
    "ThreatIntelIndicators",
    "| where TimeGenerated > ago(30d)",
    "| where tostring(Data.labels) has \"threat-intel-kit\"",
    "| summarize arg_max(TimeGenerated, *) by Id",
    "| project TimeGenerated, ObservableKey, ObservableValue, Confidence, ValidUntil, Pattern",
  ].join("\n");
}

// One bundle per drawer item: CVE exposure plus IOC hunts.
export function bundleKql(title, { cves = [], iocs = [] }) {
  const sections = [];
  if (cves.length) sections.push(cveExposureKql(cves, title));
  if (iocs.length) sections.push(iocHuntKql(iocs, title));
  if (!sections.length) {
    return header(title, ["No CVEs or indicators published in our sources for this item yet."]);
  }
  return sections.join("\n\n");
}

export function iocCsv(iocs) {
  const safe = (v) => {
    let s = String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;           // spreadsheet formula injection
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const rows = [["Indicator", "Type", "Confidence", "Role", "FirstSeen", "LastSeen", "ExpiresOn", "Actor", "Malware", "SourceUrl"]];
  for (const i of iocs) {
    rows.push([i.value, i.subtype, i.confidence ?? "", i.role_label || "", i.first_seen.slice(0, 10), i.last_seen.slice(0, 10),
      i.expires || "", i.actors.join("; "), i.malware.join("; "), i.source_url]);
  }
  return rows.map((r) => r.map(safe).join(",")).join("\n") + "\n";
}
