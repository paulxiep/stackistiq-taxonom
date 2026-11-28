// Validate taxonom data and emit the single-file JSON bundle consumers pin to:
//   dist/taxonom.json  — { taxonom_version, domains, languages, ecosystems, functions, technologies, vendor }
// Usage: node build.ts [--check]   (--check validates without writing)
import { mkdirSync, writeFileSync } from "node:fs";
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
  const out = join(ROOT, "dist");
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "taxonom.json"), JSON.stringify(normalise(taxonomy), null, 1) + "\n");
  console.log(`wrote dist/taxonom.json (v${taxonomy.taxonom_version})`);
}
console.log(`OK ${counts}`);
