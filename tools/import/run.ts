// Regenerates the imported data from sources pinned in sources.json:
//   data/languages.yml  Linguist (MIT) programming + markup languages, plus tokei (MIT OR Apache-2.0) comment/string syntax, with scc (MIT) for what tokei lacks
//   data/stats.yml      Linguist vendor.yml + documentation.yml regexes
//   data/heuristics.yml Linguist heuristics.yml: content rules that settle extensions shared by several languages
// Ids are slugs of Linguist names (C# -> csharp, C++ -> cpp).
// Usage (in Docker): docker compose run --rm tools npm run import
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { Document, isScalar, isSeq, visit } from "yaml";
import { loadYaml, ROOT } from "../lib.ts";
import { translateFlags, translateRegex } from "./regex.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const CACHE = join(HERE, ".cache");
const sources = JSON.parse(readFileSync(join(HERE, "sources.json"), "utf8"));

function slug(name: string): string {
  return name
    .replace(/\+\+/g, "pp")
    .replace(/#/g, "sharp")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

async function download(url: string, dest: string) {
  if (existsSync(dest)) return;
  const res = await fetch(url, { headers: { "User-Agent": "taxonom-import" } });
  if (!res.ok) throw new Error(`GET ${url}: ${res.status}`);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, Buffer.from(await res.arrayBuffer()));
}

function writeYaml(path: string, header: string, data: object) {
  const doc = new Document(data);
  // Short scalar lists in flow style ([a, b]) like the hand-written files.
  visit(doc, {
    Seq(_, node) {
      // [a, b] lists, and lists of such pairs (tokei's comment and quote pairs).
      const flat = (n: any): boolean => isScalar(n) || (isSeq(n) && n.items.every(flat));
      if (node.items.every(flat) && JSON.stringify(node.toJSON()).length < 90) node.flow = true;
    },
  });
  const body = doc.toString({ lineWidth: 0, flowCollectionPadding: false }).replace(/\n(?=[a-z0-9])/g, "\n\n");
  writeFileSync(path, `${header.trim()}\n\n${body}`);
  console.log(`wrote ${relative(ROOT, path)}`);
}

const s = sources.linguist;
const raw = (src: any, path: string) => `https://raw.githubusercontent.com/${src.repo}/${src.commit}/${path}`;
const file = join(CACHE, `linguist-${s.commit}.yml`);
await download(raw(s, s.path), file);
const all = loadYaml(file) as Record<string, any>;
// The types Linguist counts in language statistics.
const imported = Object.entries(all).filter(([, d]) => d.type === "programming" || d.type === "markup");
const idOf = new Map(imported.map(([name]) => [name, slug(name)]));
// An extension that is the primary (first) extension of a data/prose language is not attributed
// to a language without Linguist's heuristics: .md is Markdown (prose), not GCC Machine
// Description. Secondary claims (XML also lists .ts) don't block TypeScript.
const nonProgrammingExt = new Set(
  Object.values(all)
    .filter((d: any) => d.type !== "programming" && d.type !== "markup" && d.extensions?.length)
    .map((d: any) => d.extensions[0]),
);

// --- tokei: comment and string syntax, joined to Linguist languages by extension and filename ---
const t = sources.tokei;
const tokeiFile = join(CACHE, `tokei-${t.commit}.json`);
await download(raw(t, t.path), tokeiFile);
const tokei = Object.entries(JSON.parse(readFileSync(tokeiFile, "utf8")).languages as Record<string, any>).map(([key, d]) => ({
  key,
  name: (d.name ?? key) as string,
  exts: new Set<string>((d.extensions ?? []).map((e: string) => `.${e.toLowerCase()}`)),
  files: new Set<string>((d.filenames ?? []).map((f: string) => f.toLowerCase())),
  d,
}));
// Names compare ignoring case, spacing and a trailing parenthetical (tokei: "Standard ML (SML)").
const norm = (n: string) => n.replace(/\s*\(.*\)\s*$/, "").toLowerCase().replace(/[\s_-]+/g, "");
// tokei's file is pasted into Rust string literals, so its strings carry Rust escapes (\" and \\).
const unescape = (v: string) => v.replace(/\\(["\\])/g, "$1");
const pairs = (v?: string[][]) => (v ?? []).map((p) => p.map(unescape));
function syntaxOf(d: any) {
  const out: Record<string, unknown> = {};
  const put = (k: string, v: unknown[]) => v.length && (out[k] = v);
  put("line_comment", (d.line_comment ?? []).map(unescape));
  put("block_comment", pairs(d.multi_line_comments));
  if (d.nested) out.nested = true;
  put("nested_comments", pairs(d.nested_comments));
  put("quotes", pairs(d.quotes));
  put("verbatim_quotes", pairs(d.verbatim_quotes));
  put("doc_quotes", pairs(d.doc_quotes));
  return out;
}

// --- scc: the same syntax for what tokei leaves bare (boyter/scc, MIT) ---
const c = sources.scc;
const sccFile = join(CACHE, `scc-${c.commit}.json`);
await download(raw(c, c.path), sccFile);
const scc = Object.entries(JSON.parse(readFileSync(sccFile, "utf8")) as Record<string, any>).map(([key, d]) => ({
  key,
  name: key,
  exts: new Set<string>((d.extensions ?? []).map((e: string) => `.${e.toLowerCase()}`)),
  files: new Set<string>((d.filenames ?? []).map((f: string) => f.toLowerCase())),
  d,
}));
// scc quotes are {start, end, ignoreEscape?, docString?}: ignoreEscape strings are verbatim, docString ones are doc quotes.
function sccSyntaxOf(d: any) {
  const out: Record<string, unknown> = {};
  const put = (k: string, v: unknown[]) => v.length && (out[k] = v);
  const q = (d.quotes ?? []) as { start: string; end: string; ignoreEscape?: boolean; docString?: boolean }[];
  put("line_comment", d.line_comment ?? []);
  put("block_comment", d.multi_line ?? []);
  if (d.nestedmultiline) out.nested = true;
  put("quotes", q.filter((x) => !x.ignoreEscape && !x.docString).map((x) => [x.start, x.end]));
  put("verbatim_quotes", q.filter((x) => x.ignoreEscape && !x.docString).map((x) => [x.start, x.end]));
  put("doc_quotes", q.filter((x) => x.docString).map((x) => [x.start, x.end]));
  return out;
}

const out: Record<string, object> = {};
const conflicts: string[] = [];
const sccConflicts: string[] = [];
let sccAdded = 0;
let droppedExt = 0;
let ambiguousExt = 0;
let withSyntax = 0;
const markupAdded: string[] = [];
for (const [name, d] of imported) {
  const id = idOf.get(name)!;
  if (out[id]) throw new Error(`language id collision: ${id}`);
  const extensions = (d.extensions ?? []).filter(
    (e: string) =>
      (/^\.[A-Za-z0-9_.+-]+$/.test(e) || (droppedExt++, false)) && (!nonProgrammingExt.has(e) || (ambiguousExt++, false)),
  );
  const filenames: string[] = d.filenames ?? [];
  if (d.type === "markup") markupAdded.push(id);

  // Candidates share a (kept) extension or a filename. Never joined by name alone: the tokei entry
  // with the same (or a containing) name wins among them; without one, a candidate is used only if it is the single
  // best match and covers every extension and filename of the language (else a stray shared
  // extension, e.g. Hack's .hh and C++ headers, would borrow the wrong syntax).
  const keys = [...extensions.map((e: string) => e.toLowerCase()), ...filenames.map((f) => f.toLowerCase())];
  const pick = (pool: typeof tokei, log: string[]) => {
    const overlap = (c: (typeof tokei)[number]) => keys.filter((k) => c.exts.has(k) || c.files.has(k)).length;
    // 2: same name; 1: one name contains the other ("Wolfram" / "Wolfram Language"); 0: different.
    const nameRank = (c: (typeof tokei)[number]) => {
      const [x, y] = [norm(name), [norm(c.name), norm(c.key)]] as const;
      if (y.includes(x)) return 2;
      return y.some((n) => Math.min(n.length, x.length) >= 4 && (n.includes(x) || x.includes(n))) ? 1 : 0;
    };
    const cands = pool.map((c) => ({ c, n: overlap(c) })).filter((x) => x.n > 0);
    if (!cands.length) return null;
    cands.sort((a, b) => nameRank(b.c) - nameRank(a.c) || b.n - a.n);
    const [best, next] = cands;
    const named = nameRank(best.c) > 0;
    const ok = named || (best.n === keys.length && (!next || next.n < best.n));
    if (cands.length > 1 || !ok)
      log.push(`${name}: ${cands.map((x) => x.c.name).join(" | ")} -> ${ok ? best.c.name + (named ? " (name)" : "") : "none"}`);
    return ok ? best.c : null;
  };
  let syntax: Record<string, unknown> = {};
  let syntaxSource: "tokei" | "scc" | undefined;
  const fromTokei = pick(tokei, conflicts);
  if (fromTokei) syntax = syntaxOf(fromTokei.d);
  if (Object.keys(syntax).length) syntaxSource = "tokei";
  else {
    // tokei has nothing for it: fall back to scc, joined the same way.
    const fromScc = pick(scc, sccConflicts);
    if (fromScc) syntax = sccSyntaxOf(fromScc.d);
    if (Object.keys(syntax).length) syntaxSource = "scc";
  }
  if (syntaxSource === "tokei") withSyntax++;
  if (syntaxSource === "scc") sccAdded++;
  const group = d.group && idOf.get(d.group);
  out[id] = {
    name,
    linguist: name,
    type: d.type,
    ...(group && group !== id ? { group } : {}),
    extensions,
    ...(filenames.length ? { filenames } : {}),
    ...(syntaxSource ? { syntax, syntax_source: syntaxSource } : {}),
    source: "linguist",
  };
}
// Importing markup languages must not make extensions ambiguous that were not: a markup language
// gives up an extension to the one popular language (lib/linguist/popular.yml) that also claims it
// (.html is HTML, not Ecmarkup). Ambiguity among programming languages (.m, .pl, .h) is left alone:
// Linguist settles those with content heuristics we do not have, so they stay unattributed.
const popularFile = join(CACHE, `linguist-${s.commit}-popular.yml`);
await download(raw(s, "lib/linguist/popular.yml"), popularFile);
const popular = new Set((loadYaml(popularFile) as string[]).map((n) => idOf.get(n)).filter(Boolean));
const claimants = new Map<string, string[]>();
for (const [id, l] of Object.entries(out) as [string, any][])
  for (const e of l.extensions) claimants.set(e.toLowerCase(), [...(claimants.get(e.toLowerCase()) ?? []), id]);
const handed: string[] = [];
for (const [e, ids] of claimants) {
  const winners = ids.filter((id) => popular.has(id));
  if (ids.length < 2 || winners.length !== 1) continue;
  for (const id of ids.filter((i) => i !== winners[0] && (out[i] as any).type === "markup")) {
    const l = out[id] as any;
    l.extensions = l.extensions.filter((x: string) => x.toLowerCase() !== e);
    handed.push(`${e}: ${id} -> ${winners[0]}`);
  }
}

writeYaml(
  join(ROOT, "data/languages.yml"),
  `# GENERATED by tools/import from GitHub Linguist (MIT) @ ${s.commit.slice(0, 12)} and tokei (MIT OR Apache-2.0) @ ${t.tag} and scc (MIT) @ ${c.tag} — do not edit by hand.
# Linguist programming and markup languages (the types it counts in language statistics).
# Ids are slugs of Linguist names (C# -> csharp, C++ -> cpp).
# \`group\` mirrors Linguist: e.g. TSX is counted under TypeScript.
# \`syntax\` comes from tokei, joined to Linguist by extension and filename.`,
  Object.fromEntries(Object.entries(out).sort(([a], [b]) => a.localeCompare(b))),
);
console.log(
  `linguist: ${Object.keys(out).length} languages (${markupAdded.length} markup), ${withSyntax} with tokei syntax; ` +
    `${droppedExt} unusual and ${ambiguousExt} extensions owned by data/prose languages skipped`,
);
console.log(`popular tie-break moved ${handed.length} shared extensions:\n  ${handed.join("\n  ")}`);
console.log(`scc: ${sccAdded} languages gained syntax, ${Object.keys(out).length - withSyntax - sccAdded} have none; ${sccConflicts.length} matched several scc entries:\n  ${sccConflicts.join("\n  ")}`);
console.log(`tokei: ${conflicts.length} languages matched several tokei entries:\n  ${conflicts.join("\n  ")}`);

// --- stats: Linguist's vendored and documentation path regexes ---
const rules = async (name: string) => {
  const f = join(CACHE, `linguist-${s.commit}-${name}.yml`);
  await download(raw(s, `lib/linguist/${name}.yml`), f);
  return (loadYaml(f) as string[]).map(translateRegex);
};
const vendored = await rules("vendor");
const documentation = await rules("documentation");
writeYaml(
  join(ROOT, "data/stats.yml"),
  `# GENERATED by tools/import from GitHub Linguist (MIT) @ ${s.commit.slice(0, 12)} — do not edit by hand.
# vendor.yml and documentation.yml: paths excluded from language statistics.
# Regexes are searched against the repository-relative path with "/" separators (Linguist semantics)
# and are converted from Ruby to Python re syntax where they differ.`,
  { vendored, documentation },
);
console.log(`stats: ${vendored.length} vendored, ${documentation.length} documentation patterns`);

// --- heuristics: Linguist's content rules for extensions shared by several languages ---
// Per extension, an ordered list of rules (first match wins; no pattern = fallback), with named
// patterns expanded and regexes converted to Python re syntax. A rule's language is one of our ids,
// a list of ids (Linguist leaves it ambiguous), or null when the language is not in the bundle
// (a data or prose type such as Text): it settles the file as "not counted".
const heurFile = join(CACHE, `linguist-${s.commit}-heuristics.yml`);
await download(raw(s, "lib/linguist/heuristics.yml"), heurFile);
const heur = loadYaml(heurFile) as { disambiguations: any[]; named_patterns: Record<string, string | string[]> };
// A pattern or list of patterns becomes one regex; a list is the union of its members (Linguist
// joins them with "|", so even an inline flag switch carries into the following alternatives).
const union = (p: string | string[]) => translateRegex(translateFlags(Array.isArray(p) ? p.join("|") : p));
const named = (n: string) => {
  const p = heur.named_patterns[n];
  if (p === undefined) throw new Error(`heuristics: unknown named_pattern ${n}`);
  return p;
};
// A condition's parts all have to hold (Linguist: a rule may carry both pattern and negative_pattern).
function condition(r: any): Record<string, unknown> {
  if (r.named_pattern !== undefined && r.pattern !== undefined) throw new Error("heuristics: rule has pattern and named_pattern");
  const pattern = r.pattern ?? (r.named_pattern !== undefined ? named(r.named_pattern) : undefined);
  return {
    ...(pattern !== undefined ? { pattern: union(pattern) } : {}),
    ...(r.negative_pattern !== undefined ? { negative_pattern: union(r.negative_pattern) } : {}),
    ...(r.and !== undefined ? { and: r.and.map(condition) } : {}),
  };
}
let heurRules = 0;
let heurUncounted = 0;
let heurMulti = 0;
const heuristics: Record<string, object[]> = {};
for (const block of heur.disambiguations) {
  const rulesOf = (block.rules as any[]).map((r) => {
    const names: string[] = Array.isArray(r.language) ? r.language : [r.language];
    const ids = names.map((n) => idOf.get(n)).filter((i): i is string => !!i);
    // A list that includes a language we don't bundle can't be settled to one of ours either: not counted.
    if (ids.length < names.length) ids.length = 0;
    if (!ids.length) heurUncounted++;
    if (ids.length > 1) heurMulti++;
    heurRules++;
    return { language: ids.length === 0 ? null : Array.isArray(r.language) ? ids : ids[0], ...condition(r) };
  });
  for (const e of block.extensions as string[]) {
    const ext = e.toLowerCase();
    if (heuristics[ext]) throw new Error(`heuristics: duplicate extension ${ext}`);
    heuristics[ext] = structuredClone(rulesOf); // a copy per extension: no YAML anchors
  }
}
writeYaml(
  join(ROOT, "data/heuristics.yml"),
  `# GENERATED by tools/import from GitHub Linguist (MIT) @ ${s.commit.slice(0, 12)} — do not edit by hand.
# heuristics.yml: content rules that settle an extension shared by several languages (.m, .h, .pl).
# Per extension, ordered rules: the first rule whose condition holds on the start of the file wins,
# and a rule without a condition is the fallback. A condition may combine \`pattern\` (a regex found in
# the text), \`negative_pattern\` (a regex not found) and \`and\` (all of its conditions hold); all that
# are present must hold.
# \`language\` is a language id, a list of ids (Linguist leaves it undecided), or null when the
# language is not in the bundle (data and prose types such as Text, or a list that includes one):
# the file is not counted.
# Regexes are converted from Ruby to Python re syntax and meant to be searched with
# re.MULTILINE | re.ASCII (Ruby's ^ and $ are line anchors and \\w, \\s, \\b are ASCII).`,
  Object.fromEntries(Object.entries(heuristics).sort(([a], [b]) => a.localeCompare(b))),
);
console.log(`heuristics: ${Object.keys(heuristics).length} extensions, ${heurRules} rules (${heurUncounted} resolve to a language not in the bundle, ${heurMulti} to several)`);
