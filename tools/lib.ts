// Shared loading + validation for taxonom data.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";
import { parse } from "yaml";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCHEMA_BASE = "https://stackistiq.com/schema/taxonom/";

type Map<T> = Record<string, T>;
export interface Technology {
  name: string;
  aliases?: string[];
  ecosystems: string[];
  functions: string[];
  /** imports: a plain list only for a technology with one non-shared ecosystem; otherwise keyed by ecosystem. */
  detect?: { packages?: Map<string[]>; imports?: string[] | Map<string[]>; files?: string[]; commands?: string[] };
  alternative_to?: string[];
  built_on?: string[];
  homepage?: string;
  source?: string;
}
/** Comment and string syntax imported from tokei or scc. Pairs are [start, end]. */
export interface Syntax {
  line_comment?: string[];
  block_comment?: [string, string][];
  nested?: boolean;
  nested_comments?: [string, string][];
  quotes?: [string, string][];
  verbatim_quotes?: [string, string][];
  doc_quotes?: [string, string][];
}
export interface HeuristicCondition {
  pattern?: string;
  negative_pattern?: string;
  and?: HeuristicCondition[];
}
/** language: an id, several ids (undecided), or null (not in the bundle: not counted). */
export type HeuristicRule = HeuristicCondition & { language: string | string[] | null };
export interface Taxonomy {
  taxonom_version: string;
  domains: Map<{ name: string; description?: string }>;
  languages: Map<{
    name: string;
    linguist?: string;
    type: "programming" | "markup";
    group?: string;
    extensions: string[];
    filenames?: string[];
    syntax?: Syntax;
    syntax_source?: "tokei" | "scc";
    source?: string;
  }>;
  ecosystems: Map<{ name: string; domain: string; kind: string; languages?: string[]; registries?: string[] }>;
  functions: Map<{ name: string; domain: string; parent?: string; description?: string }>;
  technologies: Map<Technology>;
  stats: { vendored: string[]; documentation: string[] };
  /** Linguist content rules per extension, to settle an extension shared by several languages. */
  heuristics: Map<HeuristicRule[]>;
  vendor: {
    directories?: string[];
    files?: string[];
    generated?: { header_lines: number; header_markers: string[]; minified: { extensions: string[]; average_line_length: number } };
  };
  utilities: Map<string[]>;
  /** Automation identities scanners never credit (data/bots.yml). */
  bots: { suffixes: string[]; names: string[]; emails?: string[] };
}

export const loadYaml = (path: string): any => parse(readFileSync(path, "utf8"), { uniqueKeys: true });

/** Load all data, validate against schemas and cross-references. Returns the taxonomy and any errors. */
export function loadTaxonomy(): { taxonomy: Taxonomy; errors: string[] } {
  const errors: string[] = [];
  const err = (where: string, msg: string) => errors.push(`${where}: ${msg}`);

  const ajv = new Ajv2020({ allErrors: true, strict: true });
  // ajv-formats ships CJS; handle both default-export shapes.
  const addFormats = ((addFormatsModule as any).default ?? addFormatsModule) as (a: Ajv2020) => void;
  addFormats(ajv);
  const schemaDir = join(ROOT, "schema");
  for (const f of readdirSync(schemaDir)) ajv.addSchema(JSON.parse(readFileSync(join(schemaDir, f), "utf8")));
  const check = (name: string, data: unknown, where: string) => {
    const v = ajv.getSchema(`${SCHEMA_BASE}${name}.schema.json`)!;
    if (!v(data)) for (const e of v.errors ?? []) err(where, `${e.instancePath || "/"} ${e.message}`);
  };

  const data = (f: string) => join(ROOT, "data", f);
  const domains = loadYaml(data("domains.yml")); check("domains", domains, "domains.yml");
  const languages = loadYaml(data("languages.yml")); check("languages", languages, "languages.yml");
  const ecosystems = loadYaml(data("ecosystems.yml")); check("ecosystems", ecosystems, "ecosystems.yml");
  const functions = loadYaml(data("functions.yml")); check("functions", functions, "functions.yml");
  const vendor = loadYaml(data("vendor.yml")); check("vendor", vendor, "vendor.yml");
  const stats = loadYaml(data("stats.yml")); check("stats", stats, "stats.yml");
  const heuristics = loadYaml(data("heuristics.yml")); check("heuristics", heuristics, "heuristics.yml");
  const utilities = loadYaml(data("utilities.yml")) ?? {}; check("utilities", utilities, "utilities.yml");
  const bots = loadYaml(data("bots.yml")); check("bots", bots, "bots.yml");

  const technologies: Map<Technology> = {};
  const origin: Map<string> = {};
  const techDir = data("technologies");
  for (const f of readdirSync(techDir).filter((f) => f.endsWith(".yml")).sort()) {
    const where = relative(ROOT, join(techDir, f));
    const file = loadYaml(join(techDir, f)) ?? {};
    check("technologies", file, where);
    for (const [id, t] of Object.entries(file as Map<Technology>)) {
      if (origin[id]) err(where, `duplicate technology id '${id}' (also in ${origin[id]})`);
      technologies[id] = t;
      origin[id] = where;
    }
  }

  const has = (m: object, id: string) => Object.hasOwn(m, id);
  for (const [id, l] of Object.entries(languages as Taxonomy["languages"]))
    if (l.group && !has(languages, l.group)) err("languages.yml", `${id}.group '${l.group}' unknown`);
  // Heuristic rules must name bundled languages (their regexes are compiled in Python by tests/test_heuristics.py).
  for (const [ext, rules] of Object.entries(heuristics as Taxonomy["heuristics"]))
    for (const r of rules)
      for (const l of [r.language ?? []].flat()) if (!has(languages, l)) err("heuristics.yml", `${ext}: language '${l}' unknown`);
  for (const [id, e] of Object.entries(ecosystems as Taxonomy["ecosystems"])) {
    if (!has(domains, e.domain)) err("ecosystems.yml", `${id}.domain '${e.domain}' unknown`);
    for (const l of e.languages ?? []) if (!has(languages, l)) err("ecosystems.yml", `${id}.languages '${l}' unknown`);
  }
  for (const [id, fn] of Object.entries(functions as Taxonomy["functions"])) {
    if (!has(domains, fn.domain)) err("functions.yml", `${id}.domain '${fn.domain}' unknown`);
    const seen = new Set([id]);
    for (let p = fn.parent; p; p = (functions as Taxonomy["functions"])[p]?.parent) {
      if (!has(functions, p)) { err("functions.yml", `${id} parent '${p}' unknown`); break; }
      if (seen.has(p)) { err("functions.yml", `${id} parent cycle`); break; }
      seen.add(p);
    }
  }
  for (const [id, t] of Object.entries(technologies)) {
    const w = `${origin[id]}:${id}`;
    for (const e of t.ecosystems) if (!has(ecosystems, e)) err(w, `ecosystem '${e}' unknown`);
    for (const f of t.functions) if (!has(functions, f)) err(w, `function '${f}' unknown`);
    // Imports belong to one ecosystem each: a plain list is only unambiguous with one language ecosystem.
    const langEcos = t.ecosystems.filter((e) => (ecosystems as Taxonomy["ecosystems"])[e]?.kind !== "shared");
    const imports = t.detect?.imports;
    if (Array.isArray(imports) && langEcos.length !== 1)
      err(w, `imports must be keyed by ecosystem (${langEcos.join(", ") || "no language ecosystem"}), e.g. imports: { ${langEcos[0] ?? "python"}: [...] }`);
    else if (imports && !Array.isArray(imports))
      for (const e of Object.keys(imports))
        if (!langEcos.includes(e)) err(w, `imports key '${e}' is not one of this technology's language ecosystems`);
    for (const rel of ["alternative_to", "built_on"] as const)
      for (const r of t[rel] ?? []) {
        if (!has(technologies, r)) err(w, `${rel} '${r}' unknown`);
        if (r === id) err(w, `${rel} references itself`);
      }
  }

  // A utility must never also be a technology's detection package (it would be hidden).
  const techPackages = new Map<string, string>();
  for (const [id, t] of Object.entries(technologies))
    for (const [reg, names] of Object.entries(t.detect?.packages ?? {})) for (const n of names) techPackages.set(`${reg}:${n}`, id);
  for (const [reg, names] of Object.entries(utilities as Map<string[]>))
    for (const n of names) if (techPackages.has(`${reg}:${n}`)) err("utilities.yml", `${reg}:${n} is also a package of technology '${techPackages.get(`${reg}:${n}`)}'`);

  const taxonom_version = readFileSync(join(ROOT, "VERSION"), "utf8").trim();
  return { taxonomy: { taxonom_version, domains, languages, ecosystems, functions, technologies, stats, heuristics, vendor, utilities, bots }, errors };
}

/** Mirror alternative_to so every pair is listed on both sides; sort keys for stable output. */
export function normalise(t: Taxonomy): Taxonomy {
  const techs = structuredClone(t.technologies);
  for (const [id, tech] of Object.entries(techs))
    for (const other of tech.alternative_to ?? []) {
      const o = techs[other];
      if (o && !(o.alternative_to ?? []).includes(id)) o.alternative_to = [...(o.alternative_to ?? []), id];
    }
  for (const tech of Object.values(techs)) tech.alternative_to?.sort();
  const sorted = <T>(m: Record<string, T>) => Object.fromEntries(Object.entries(m).sort(([a], [b]) => a.localeCompare(b)));
  return { ...t, technologies: sorted(techs) };
}
