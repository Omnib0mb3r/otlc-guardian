/**
 * Words no committed test fixture may hold.
 *
 * The neutral words keep the check running on any machine. A machine adds
 * its own private words (a person's name, an employer, a template) through
 * GUARDIAN_PRIVATE_WORDS (comma-separated) or the gitignored file
 * tests/private-words.local.txt (one word per line, # starts a comment).
 * tests/fixtures/inbound/make_fixtures.py reads the same two sources.
 */

import { existsSync, readFileSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";

export const NEUTRAL_PRIVATE_WORDS = Object.freeze(["jdoe", "acme"]);
export const PRIVATE_WORDS_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), "private-words.local.txt");

export function privateWords({ env = process.env, file = PRIVATE_WORDS_FILE } = {}) {
  const words = new Set(NEUTRAL_PRIVATE_WORDS);
  for (const w of (env.GUARDIAN_PRIVATE_WORDS ?? "").split(",")) words.add(w.trim().toLowerCase());
  if (existsSync(file)) {
    for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
      if (!line.trim().startsWith("#")) words.add(line.trim().toLowerCase());
    }
  }
  words.delete("");
  return [...words].sort();
}

export function privateWordsPattern(words) {
  return new RegExp(words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "i");
}
