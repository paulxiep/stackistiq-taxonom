// Validate taxonom data and emit the single-file JSON bundle consumers pin to:
//   stackistiq-extract/taxonom.json  — { taxonom_version, domains, languages, ecosystems, functions, technologies, stats, heuristics, vendor, utilities, bots }
// and refresh the other files the stackistiq-extract skill bundles.
// Usage: node build.ts [--check]   (--check validates without writing)
import { copyFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadTaxonomy, normalise, ROOT } from "./lib.ts";

const { taxonomy, errors } = loadTaxonomy();
const counts = ["domains", "languages", "ecosystems", "functions", "technologies"]
  .map((k) => `${k}=${Object.keys((taxonomy as any)[k]).length}`)
  .join(" ");

if (errors.length) {
  console.error(errors.join("\n"));
  console.error(`FAIL (${errors.length} errors) ${counts}`);
  process.exit(1);
}

if (!process.argv.includes("--check")) {
  // The bundle is written straight into the skill folder, the distributable, together with the
  // artifact contract and the license + notices that must travel with it. Pretty-printed so diffs
  // and line-based searches stay readable.
  const skill = join(ROOT, "stackistiq-extract");
  writeFileSync(join(skill, "taxonom.json"), JSON.stringify(normalise(taxonomy), null, 1) + "\n");
  for (const [from, to] of [["schema/artifact.schema.json", "artifact.schema.json"], ["LICENSE", "LICENSE"], ["NOTICE", "NOTICE"]])
    copyFileSync(join(ROOT, from), join(skill, to));
  console.log(`wrote stackistiq-extract/taxonom.json (v${taxonomy.taxonom_version}); copied artifact.schema.json, LICENSE, NOTICE`);
}
console.log(`OK ${counts}`);
