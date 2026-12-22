# opencode-rw-guard

Path-based read/write access control for OpenCode, implemented as a permission
hook, plus the ability to remove tools from the catalog.

## Why

OpenCode's built-in `permissions` matcher compares a rule's pattern against the
resource string **verbatim**. For paths inside the active Location the resource
arrives **relative** (e.g. `.config/foo`), while patterns written with `~` or an
absolute path are expanded to absolute — so they silently fail to match. This
plugin normalizes both sides (absolute, `~`, and Location-relative), so a rule
works regardless of the form. It also derives write access from read access and
can hide tools entirely (not just deny them at call time).

## Install

Add to `opencode.jsonc` (relative paths resolve from the config file):

```jsonc
{
  "plugins": [
    {
      "package": "./plugins/rw-guard",
      "options": {
        "default": "deny",
        "rules": [
          { "resource": "~/projects/**", "access": "write" },
          { "resource": "~/.gitconfig", "access": "read" },
          { "resource": "~/.config/opencode/**", "access": "write" },
          { "resource": "~/.config/opencode/*token*", "access": "none" }
        ],
        "disableTools": ["grep"]
      }
    }
  ]
}
```

Or from a published package:

```jsonc
{ "plugins": [{ "package": "opencode-rw-guard", "options": { "default": "deny", "rules": [] } }] }
```

## Options

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `default` | `"none" \| "read" \| "write" \| "ask"` | `"ask"` | Access for paths that match no rule. |
| `rules` | `{ resource, access }[]` | `[]` | Ordered rules. **Last match wins.** |
| `disableTools` | `string[]` | `[]` | Tool ids to remove from the catalog (e.g. `["grep"]`). |

### Access levels

`access` applies to both `read` and `edit`, with `write` implying `read`:

| `access` | `read` | `edit` / `write` / `patch` |
| --- | --- | --- |
| `none` | deny | deny |
| `read` | allow | deny |
| `write` | allow | allow |
| `ask` | ask | ask |

`resource` is a glob where `*` matches any characters (including `/`) and `?`
matches one. `~` is expanded. A rule may be written absolute, `~`-based, or
relative to the active Location.

## Reload

Plugin **options are read once at `setup`**. After editing them in
`opencode.jsonc`, reload so the plugin re-runs `setup`:

```bash
opencode reload
```

## License

MIT
