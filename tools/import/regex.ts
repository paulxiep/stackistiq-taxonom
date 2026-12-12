// Ruby (Onigmo) regex source -> Python `re` source, for the Linguist path rules in data/stats.yml.
// Linguist's patterns are plain paths: only the few Ruby-only constructs below ever occur, and
// the result is verified by compiling every pattern with Python re (see the import notes in the README).
export function translateRegex(src: string): string {
  return src
    .replace(/\\z/g, "\\Z") // Ruby \z (end of string) is Python \Z
    .replace(/\\h/g, "[0-9a-fA-F]") // Ruby \h is a hex digit
    .replace(/\(\?<([A-Za-z_]\w*)>/g, "(?P<$1>") // named groups
    .replace(/\\\//g, "/"); // an escaped slash is just a slash
}

// Ruby allows an inline flag switch anywhere ("^(?i)[^\"m]*mov": it applies to the rest of the
// enclosing group, alternatives included); Python only accepts a switch-on at the very start (and
// a switch-off only in a scoped group). Rewrite a
// mid-pattern switch as a scoped group over the same span. Ruby's "m" (dot matches newline) is
// Python's "s". Used for Linguist's heuristics.yml, whose patterns mix both styles.
export function translateFlags(src: string): string {
  const flags = (f: string) => f.replace(/m/g, "s");
  let out = "";
  const open: number[] = [0]; // per open group: scoped groups to close with it (index 0 = whole pattern)
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") {
      out += c + (src[++i] ?? "");
    } else if (c === "[") {
      // A character class runs to its first unescaped "]" (a leading "]" or "^]" is literal).
      let j = i + 1;
      if (src[j] === "^") j++;
      if (src[j] === "]") j++;
      for (; j < src.length && src[j] !== "]"; j++) if (src[j] === "\\") j++;
      out += src.slice(i, j + 1);
      i = j;
    } else if (c === "(") {
      const bare = /^\(\?([imx]+(?:-[imx]+)?|-[imx]+)\)/.exec(src.slice(i));
      const scoped = /^\(\?([imx]*(?:-[imx]+)?):/.exec(src.slice(i));
      if (bare && i === 0 && !bare[1].includes("-")) {
        out += `(?${flags(bare[1])})`;
        i += bare[0].length - 1;
      } else if (bare) {
        out += `(?${flags(bare[1])}:`;
        open[open.length - 1]++;
        i += bare[0].length - 1;
      } else if (scoped && scoped[1]) {
        out += `(?${flags(scoped[1])}:`;
        open.push(0);
        i += scoped[0].length - 1;
      } else {
        out += c;
        open.push(0);
      }
    } else if (c === ")") {
      out += ")".repeat(open.pop() ?? 0) + c;
      if (!open.length) open.push(0);
    } else out += c;
  }
  return out + ")".repeat(open[0]);
}
