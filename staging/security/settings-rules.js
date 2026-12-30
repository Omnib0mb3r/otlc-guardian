/**
 * ============================================================
 * OTLC GUARDIAN - Which settings values Claude Code accepts
 * // security · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * Checks a settings object against settings-rules.json, which
 * scripts/settings-rules.mjs makes from the published Claude Code settings
 * schema. The rules use a small part of JSON Schema; the script refuses a
 * schema that needs more than RULE_KEYWORDS.
 *
 * No dependencies, no side effects on import.
 * ============================================================
 */

import { readFileSync } from "node:fs";

/**
 * What a rule may hold, as in JSON Schema but for two: with
 * "additionalProperties": false other names are unknown, not wrong, and
 * "enum" judges text only; a "type" beside it judges the rest.
 */
export const RULE_KEYWORDS = ["type", "const", "enum", "minimum", "maximum", "exclusiveMinimum", "minLength", "minItems", "maxItems",
  "pattern", "format", "items", "properties", "required", "additionalProperties", "propertyNames", "anyOf", "$ref"];

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const TYPES = {
  object:  [isObject, "an object"],
  array:   [Array.isArray, "an array"],
  string:  [(v) => typeof v === "string", "a string"],
  number:  [(v) => typeof v === "number" && Number.isFinite(v), "a number"],
  integer: [Number.isInteger, "an integer"],
  boolean: [(v) => typeof v === "boolean", "a boolean"],
  null:    [(v) => v === null, "null"],
};

// Names and values come from the file and are echoed into messages a model
// reads, so they are cut short and lose what could act as markup there.
const printable = (text) => String(text).replace(/[^\x20-\x7E]/g, "?").replace(/[<>[\]{}`]/g, "").slice(0, 40);

function describe(value) {
  if (value === undefined) return "missing";
  if (typeof value === "string") return `"${printable(value)}"`;
  if (value === null || typeof value === "number" || typeof value === "boolean") return String(value);
  return Array.isArray(value) ? "an array" : "an object";
}

/** Every reason a value breaks a rule, and every name under it the rule does not list. */
function judge(rule, value, at, rules) {
  if (rule.$ref) return judge(rules.schema.$defs[rule.$ref.split("/").pop()], value, at, rules);
  if (rule.anyOf) return judgeAny(rule.anyOf, value, at, rules);
  const rejected = [], unknown = [];
  const reject = (expected, extra) => rejected.push({ at, value, expected, ...extra });
  const under = (sub, v, where) => {
    const inner = judge(sub, v, where, rules);
    rejected.push(...inner.rejected);
    unknown.push(...inner.unknown);
  };

  const types = [rule.type ?? []].flat();
  if (types.length > 0 && !types.some((t) => TYPES[t][0](value))) {
    reject(types.map((t) => TYPES[t][1]).join(" or "));
    return { rejected, unknown };
  }
  if ("const" in rule && value !== rule.const) reject(JSON.stringify(rule.const), { kind: true });
  if (rule.enum && typeof value === "string" && !rule.enum.includes(value)) reject(rule.enum.map((w) => JSON.stringify(w)).join(" or "));
  if (typeof value === "number") {
    if (value < rule.minimum) reject(`at least ${rule.minimum}`);
    if (value > rule.maximum) reject(`at most ${rule.maximum}`);
    if (value <= rule.exclusiveMinimum) reject(`more than ${rule.exclusiveMinimum}`);
  }
  if (typeof value === "string") {
    if (value.length < rule.minLength) reject("some text");
    if (rule.pattern && !new RegExp(rule.pattern).test(value)) reject(`text that matches ${rule.pattern}`);
    if (rule.format === "uri" && !URL.canParse(value)) reject("a URL");
  }
  if (Array.isArray(value)) {
    if (value.length < rule.minItems) reject(`at least ${rule.minItems} item${rule.minItems === 1 ? "" : "s"}`);
    if (value.length > rule.maxItems) reject(`at most ${rule.maxItems} items`);
    if (rule.items) value.forEach((v, i) => under(rule.items, v, `${at}[${i}]`));
  }
  if (isObject(value)) {
    const join = (name) => (at ? `${at}.${name}` : name);
    for (const name of rule.required ?? []) {
      if (Object.hasOwn(value, name)) continue;
      const sub = rule.properties[name];
      rejected.push({ at: join(name), value: undefined, expected: expectation(sub, rules), kind: "const" in sub });
    }
    for (const [name, v] of Object.entries(value)) {
      const where = join(printable(name));
      if (rule.properties && Object.hasOwn(rule.properties, name)) under(rule.properties[name], v, where);
      else if (rule.additionalProperties === false) unknown.push(where);
      else if (rule.propertyNames && !new RegExp(rule.propertyNames.pattern).test(name)) {
        rejected.push({ at: where, value: name, expected: `a name that matches ${rule.propertyNames.pattern}` });
      } else if (rule.additionalProperties) under(rule.additionalProperties, v, where);
    }
  }
  return { rejected, unknown };
}

/** What a rule asks for, in words, for a value that is missing. */
function expectation(rule, rules) {
  if (rule.$ref) return expectation(rules.schema.$defs[rule.$ref.split("/").pop()], rules);
  if ("const" in rule) return JSON.stringify(rule.const);
  if (rule.anyOf) return [...new Set(rule.anyOf.map((r) => expectation(r, rules)))].join(" or ");
  return [rule.type ?? []].flat().map((t) => TYPES[t][1]).join(" or ") || "a value";
}

/**
 * One of several forms, such as the five kinds of hook. When none fits, the
 * one the value comes closest to is reported: first by the word that names
 * the kind, then by the number of faults. What the others ask for at the
 * same place is named with it.
 */
function judgeAny(forms, value, at, rules) {
  const tried = forms.map((form) => judge(form, value, at, rules));
  const wrongKind = (t) => t.rejected.filter((r) => r.kind).length;
  const [best] = [...tried].sort((a, b) => wrongKind(a) - wrongKind(b) || a.rejected.length - b.rejected.length || a.unknown.length - b.unknown.length);
  if (best.rejected.length === 0) return best;
  const [first] = best.rejected;
  if (first.at !== at && !first.kind) return best;
  const expected = [...new Set(tried.flatMap((t) => t.rejected.filter((r) => r.at === first.at).map((r) => r.expected)))].join(" or ");
  return { rejected: [{ ...first, expected }], unknown: best.unknown };
}

/**
 * How Claude Code takes a settings object.
 * @param {object} settings
 * @param {object} rules - from loadSettingsRules()
 * @returns {{ drops: string[], ignored: string[], unknown: string[] }}
 *   drops: values for which Claude Code loads nothing from the file;
 *   ignored: values in a hook entry that Claude Code leaves out, the rest
 *   of the file loading; unknown: names the rules do not list
 */
export function checkSettings(settings, rules) {
  const { hooks, ...rest } = settings;
  const words = (r) => `"${r.at}" is ${describe(r.value)} where Claude Code expects ${r.expected}`;
  const top = judge(rules.schema, rest, "", rules);
  const result = { drops: top.rejected.map(words), ignored: [], unknown: top.unknown };
  if (!Object.hasOwn(settings, "hooks")) return result;
  if (!isObject(hooks)) return { ...result, drops: [...result.drops, words({ at: "hooks", value: hooks, expected: "an object" })] };
  for (const [event, blocks] of Object.entries(hooks)) {
    const at = `hooks.${printable(event)}`;
    if (!rules.events.includes(event)) {
      result.unknown.push(at);
      continue;
    }
    const { rejected, unknown } = judge(rules.eventRule, blocks, at, rules);
    (rules.strictEvents.includes(event) ? result.drops : result.ignored).push(...rejected.map(words));
    result.unknown.push(...unknown);
  }
  return result;
}

/** Reads the rules that lie beside this module, or another file of the same form. */
export function loadSettingsRules(file = new URL("./settings-rules.json", import.meta.url)) {
  const rules = JSON.parse(readFileSync(file, "utf8"));
  if (!isObject(rules?.schema) || !isObject(rules.eventRule) || !Array.isArray(rules.events) || !Array.isArray(rules.strictEvents)) {
    throw new Error("settings-rules.json does not hold Guardian's settings rules");
  }
  return rules;
}
