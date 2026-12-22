// opencode-rw-guard
//
// Path-based read/write access control for OpenCode, implemented as a
// permission hook, plus the ability to remove tools from the catalog.
//
// Why a plugin instead of plain config rules: the built-in `permissions`
// matcher compares a rule's pattern against the resource string verbatim. For
// paths inside the active Location the resource arrives *relative*
// (e.g. ".config/foo"), so absolute or `~`-expanded patterns silently fail to
// match. This plugin normalizes both sides (absolute, `~`, and Location-relative)
// so a rule works regardless of the form.
//
// Access levels (per path), with `write` implying `read`:
//   none  -> read: deny,  edit: deny
//   read  -> read: allow, edit: deny
//   write -> read: allow, edit: allow
//   ask   -> read: ask,   edit: ask
// The `edit` action covers the `edit`, `write`, and `patch` tools.

import { Plugin } from "@opencode/plugin"

type Access = "none" | "read" | "write" | "ask"

interface Rule {
  /** Path glob. `*` matches any characters (including `/`), `?` exactly one. */
  resource: string
  access: Access
}

interface Options {
  /** Access for paths that match no rule. Default: "ask". */
  default?: Access
  rules?: Rule[]
  /** Tool ids to remove from the catalog entirely, e.g. ["grep"]. */
  disableTools?: string[]
}

const HOME = process.env.HOME ?? ""

function expandHome(p: string): string {
  if (!HOME) return p
  if (p === "~") return HOME
  if (p.startsWith("~/")) return HOME + p.slice(1)
  return p
}

/** Compile an OpenCode-style glob (`*` crosses `/`, `?` is one char). */
function globToRe(pattern: string): RegExp {
  let out = "^"
  for (const ch of pattern) {
    if (ch === "*") out += ".*"
    else if (ch === "?") out += "."
    else out += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  }
  return new RegExp(out + "$")
}

/** Candidate forms of a path: as given, `~`-expanded, and Location-anchored. */
function formsOf(p: string, locationDir: string): string[] {
  const out = new Set<string>()
  out.add(p)
  out.add(expandHome(p))
  if (!p.startsWith("/")) {
    out.add(`${locationDir}/${p}`)
    out.add(`${locationDir}/${expandHome(p)}`)
  }
  return [...out]
}

function matches(pattern: string, resource: string, locationDir: string): boolean {
  const pats = formsOf(pattern, locationDir)
  const vals = formsOf(resource, locationDir)
  for (const p of pats) {
    const re = globToRe(p)
    for (const v of vals) if (re.test(v)) return true
  }
  return false
}

/** Resolve access for a resource: last matching rule wins, else the default. */
function accessFor(resource: string, rules: Rule[], locationDir: string, def: Access): Access {
  let acc: Access | undefined
  for (const r of rules) {
    if (matches(r.resource, resource, locationDir)) acc = r.access
  }
  return acc ?? def
}

function effectFor(action: "read" | "edit", access: Access): "allow" | "deny" | "ask" {
  if (action === "read") {
    if (access === "none") return "deny"
    if (access === "ask") return "ask"
    return "allow" // read | write
  }
  if (access === "write") return "allow"
  if (access === "ask") return "ask"
  return "deny" // none | read
}

export default Plugin.define({
  id: "rw-guard",
  async setup(ctx) {
    const opts = (ctx.options ?? {}) as Options
    const hasRules = Array.isArray(opts.rules) || opts.default !== undefined
    const disable = Array.isArray(opts.disableTools) ? opts.disableTools : []
    if (!hasRules && disable.length === 0) return

    if (disable.length > 0) {
      ctx.tool.transform((editor) => {
        for (const name of disable) editor.remove(name)
      })
    }

    if (!hasRules) return

    const rules: Rule[] = Array.isArray(opts.rules) ? opts.rules : []
    const def: Access = opts.default ?? "ask"
    const locationDir: string = ctx.location?.directory ?? HOME

    await ctx.permission.hook("evaluate", (event) => {
      if (event.action !== "read" && event.action !== "edit") return

      // Any deny denies; otherwise any ask asks; otherwise allow.
      let effect: "allow" | "deny" | "ask" = "allow"
      for (const res of event.resources) {
        const e = effectFor(event.action, accessFor(res, rules, locationDir, def))
        if (e === "deny") { effect = "deny"; break }
        if (e === "ask") effect = "ask"
      }

      event.effect = effect
      if (effect === "deny") event.message = "blocked by rw-guard policy"
    })
  },
})
