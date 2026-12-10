import type { Analysis, Campaign, EventItem } from "./types";

export type RedactionSummary = {
  hosts: number;
  identities: number;
  emails: number;
  ips: number;
  paths: number;
  domains: number;
  sources: number;
  total: number;
  /** Field keys whose non-empty values were exported unchanged in at least one event. */
  untouchedFieldKeys: string[];
  untouchedFieldCount: number;
  /** Number of distinct pseudonyms per category, e.g. 3 hosts → [REDACTED_HOST_1..3]. */
  distinct: Record<RedactionCategory, number>;
};
export type RedactionResult = { analysis: Analysis; summary: RedactionSummary };
export type RedactionCategory = "hosts" | "identities" | "emails" | "ips" | "paths" | "domains" | "sources";

type KnownValue = { value: string; category: RedactionCategory };

const LABELS: Record<RedactionCategory, string> = {
  hosts: "HOST",
  identities: "IDENTITY",
  emails: "EMAIL",
  ips: "IP",
  paths: "PATH",
  domains: "DOMAIN",
  sources: "SOURCE",
};
export const MAX_UNTOUCHED_KEYS = 50;

const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const DOMAIN_IDENTITY_RE = /(?<![\w:])[A-Za-z0-9][A-Za-z0-9._-]{1,}\\[A-Za-z0-9._-]{1,}\$?(?![\w])/g;
const SID_RE = /\bS-\d(?:-\d+){2,}\b/gi;
const MACHINE_ACCOUNT_RE = /\b[A-Za-z0-9][A-Za-z0-9_.-]{1,}\$(?![\w])/g;
const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
const IPV4_MAPPED_IPV6_RE = /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,8}(?:\d{1,3}\.){3}\d{1,3}(?![\w:])/gi;
const IPV6_RE = /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,8}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])/g;
const QUOTED_PATH_RE = /(["'])(?=((?:[A-Za-z]:\\|\\\\)))([\s\S]*?)\1/g;
const UNQUOTED_PATH_RE =
  /(?<![\w])(?:[A-Za-z]:\\|\\\\)(?:[^\\/:*?"<>|\r\n]+\\)+[^\\/:*?"<>|\r\n]*?\.[A-Za-z0-9]{1,8}(?=$|[\s,;:!?)]|["'])/g;
// Three or more DNS labels ending in an alphabetic TLD (fileserver.corp.example).
// Two-label names are skipped on purpose so file names such as app.exe survive.
const FQDN_RE =
  /(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z][A-Za-z0-9-]{1,62}(?![\w.-])/g;
const IDENTITY_KEY_RE =
  /(user(name)?|account|upn|principal|subject.*user|target.*user|machineaccount|sid|email|membername)/i;
const EMAIL_KEY_RE = /(email|mail)/i;
const HOST_KEY_RE = /(computer|host(name)?|workstation|machine|servername|dnshostname)/i;
const DOMAIN_KEY_RE = /(domain(name)?|queryname|(^|[._])query$|realm)$/i;
const PATH_KEY_RE = /(path|filename|image|executable|process(name)?|command(line)?)/i;
const IP_KEY_RE = /(^|[._])(ip|ipaddress|sourceaddress|destinationaddress|remoteaddress|clientaddress|address)$/i;
const SOURCE_KEY_RE = /(^|[._])(source|sourcename|sourcefile|logfile)$/i;
const REPLACEMENT_RE = /^\[REDACTED_[A-Z]+(?:_\d+)?\]$/;
const PATTERNED_RE = /\[REDACTED_[A-Z]+(?:_\d+)?\]/;

/** Consistent pseudonyms: the same value always maps to the same numbered token. */
class Pseudonyms {
  private readonly tokens = new Map<string, string>();
  readonly distinct: Record<RedactionCategory, number> = {
    hosts: 0,
    identities: 0,
    emails: 0,
    ips: 0,
    paths: 0,
    domains: 0,
    sources: 0,
  };

  token(category: RedactionCategory, value: string): string {
    const key = `${category}\u0000${value.trim().toLocaleLowerCase()}`;
    const existing = this.tokens.get(key);
    if (existing) return existing;
    this.distinct[category] += 1;
    const token = `[REDACTED_${LABELS[category]}_${this.distinct[category]}]`;
    this.tokens.set(key, token);
    return token;
  }
}

type Context = { names: Pseudonyms; summary: RedactionSummary; known: KnownMatcher | null };

function increment(summary: RedactionSummary, category: RedactionCategory): void {
  summary[category] += 1;
  summary.total += 1;
}

export function fieldCategory(key: string): RedactionCategory | null {
  if (EMAIL_KEY_RE.test(key)) return "emails";
  if (IDENTITY_KEY_RE.test(key)) return "identities";
  if (DOMAIN_KEY_RE.test(key)) return "domains";
  if (HOST_KEY_RE.test(key)) return "hosts";
  if (PATH_KEY_RE.test(key)) return "paths";
  if (IP_KEY_RE.test(key)) return "ips";
  if (SOURCE_KEY_RE.test(key)) return "sources";
  return null;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Matches every known structured value in one pass. Building a single
 * alternation once per redaction run replaces the previous per-string,
 * per-value RegExp construction that made redaction quadratic.
 */
type KnownMatcher = { pattern: RegExp; byValue: Map<string, KnownValue> };

function collectKnownValues(source: Analysis): KnownMatcher | null {
  const byValue = new Map<string, KnownValue>();
  const add = (value: string, category: RedactionCategory) => {
    const candidate = value.trim();
    if (candidate.length < 2 || REPLACEMENT_RE.test(candidate)) return;
    const key = candidate.toLocaleLowerCase();
    if (!byValue.has(key)) byValue.set(key, { value: candidate, category });
  };
  for (const event of source.events) {
    add(event.computer ?? "", "hosts");
    for (const [key, value] of Object.entries(event.fields ?? {})) {
      const category = fieldCategory(key);
      if (category) add(value, category);
    }
  }
  if (!byValue.size) return null;
  const alternatives = [...byValue.values()]
    .map((item) => item.value)
    .sort((a, b) => b.length - a.length)
    .map(escapeRegExp);
  return { pattern: new RegExp(`(?<![A-Za-z0-9_])(?:${alternatives.join("|")})(?![A-Za-z0-9_])`, "gi"), byValue };
}

function replaceKnownValues(value: string, context: Context): string {
  if (!context.known) return value;
  const { pattern, byValue } = context.known;
  pattern.lastIndex = 0;
  return value.replace(pattern, (match) => {
    const item = byValue.get(match.toLocaleLowerCase());
    if (!item) return match;
    increment(context.summary, item.category);
    return context.names.token(item.category, item.value);
  });
}

function isValidIpv4(value: string): boolean {
  const octets = value.split(".").map(Number);
  return octets.length === 4 && octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255);
}

function isValidIpv6(value: string): boolean {
  const withoutZone = value.split("%")[0];
  const pieces = withoutZone.split(":");
  const hasCompression = withoutZone.includes("::");
  if (withoutZone.includes(":::")) return false;
  const expandedCount = pieces.reduce((count, piece) => {
    if (!piece) return count;
    if (piece.includes(".")) return count + 2;
    return count + 1;
  }, 0);
  if (hasCompression ? expandedCount >= 8 : expandedCount !== 8) return false;
  return pieces
    .filter(Boolean)
    .every((piece) => (piece.includes(".") ? isValidIpv4(piece) : /^[0-9A-Fa-f]{1,4}$/.test(piece)));
}

function replacePattern(
  value: string,
  pattern: RegExp,
  category: RedactionCategory,
  context: Context,
  validate?: (match: string) => boolean,
): string {
  return value.replace(pattern, (match: string) => {
    if (validate && !validate(match)) return match;
    increment(context.summary, category);
    return context.names.token(category, match);
  });
}

function redactPaths(value: string, context: Context): string {
  const next = value.replace(QUOTED_PATH_RE, (match: string, _quote: string, _root: string, path: string) => {
    if (!path) return match;
    increment(context.summary, "paths");
    return context.names.token("paths", path);
  });
  return next.replace(UNQUOTED_PATH_RE, (match: string) => {
    increment(context.summary, "paths");
    return context.names.token("paths", match);
  });
}

function redactText(value: string, context: Context): string {
  if (!value) return value;
  let next = redactPaths(value, context);
  next = replacePattern(next, EMAIL_RE, "emails", context);
  next = replacePattern(next, DOMAIN_IDENTITY_RE, "identities", context);
  next = replacePattern(next, SID_RE, "identities", context);
  next = replacePattern(next, MACHINE_ACCOUNT_RE, "identities", context);
  next = replacePattern(next, IPV4_MAPPED_IPV6_RE, "ips", context, isValidIpv6);
  next = replacePattern(next, IPV4_RE, "ips", context, isValidIpv4);
  next = replacePattern(next, IPV6_RE, "ips", context, isValidIpv6);
  next = replaceKnownValues(next, context);
  return replacePattern(next, FQDN_RE, "domains", context);
}

function redactField(key: string, value: string, context: Context, untouched: Set<string>): string {
  const category = fieldCategory(key);
  if (category && value) {
    increment(context.summary, category);
    return context.names.token(category, value);
  }
  const next = redactText(value, context);
  if (value && next === value && !PATTERNED_RE.test(value)) untouched.add(key);
  return next;
}

function redactEvent(event: EventItem, context: Context, untouched: Set<string>): EventItem {
  const fields = Object.fromEntries(
    Object.entries(event.fields ?? {}).map(([key, value]) => [key, redactField(key, value, context, untouched)]),
  );
  let computer = event.computer ?? "";
  if (computer) {
    increment(context.summary, "hosts");
    computer = context.names.token("hosts", computer);
  }
  return { ...event, computer, summary: redactText(event.summary, context), fields };
}

function redactCampaign(campaign: Campaign, context: Context): Campaign {
  return {
    ...campaign,
    title: redactText(campaign.title, context),
    reasons: campaign.reasons.map((reason) => redactText(reason, context)),
  };
}

export function redactAnalysis(source: Analysis): RedactionResult {
  const names = new Pseudonyms();
  const summary: RedactionSummary = {
    hosts: 0,
    identities: 0,
    emails: 0,
    ips: 0,
    paths: 0,
    domains: 0,
    sources: source.source ? 1 : 0,
    total: source.source ? 1 : 0,
    untouchedFieldKeys: [],
    untouchedFieldCount: 0,
    distinct: names.distinct,
  };
  const context: Context = { names, summary, known: collectKnownValues(source) };
  const untouched = new Set<string>();
  const events = source.events.map((event) => redactEvent(event, context, untouched));
  const incidents = source.incidents.map((incident) => ({
    ...incident,
    title: redactText(incident.title, context),
    reasons: incident.reasons.map((reason) => redactText(reason, context)),
  }));
  const campaigns = source.campaigns?.map((campaign) => redactCampaign(campaign, context));
  summary.untouchedFieldKeys = [...untouched].sort((a, b) => a.localeCompare(b)).slice(0, MAX_UNTOUCHED_KEYS);
  summary.untouchedFieldCount = untouched.size;
  summary.distinct = { ...names.distinct };
  return {
    analysis: { ...source, source: "[REDACTED_SOURCE].evtx", events, incidents, ...(campaigns ? { campaigns } : {}) },
    summary,
  };
}
