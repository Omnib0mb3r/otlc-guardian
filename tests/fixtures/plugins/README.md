# Plugin fixtures

Folders laid out like a Claude Code plugin in the plugin cache, for the
inbound folder check and the plugin hooks.

- `clean/`: one manifest and one skill, plain text only.
- `bundle/`: shaped like the Claude-BugHunter bundle
  (github.com/elementalsouls/Claude-BugHunter, commit `04abf74`, MIT
  licence). `scripts/install.sh` is copied from it with its dashes
  turned into hyphens and nothing else changed. The
  manifests keep the bundle's shape (skills, a stdio MCP server, a
  `userConfig` token passed as env) with the author replaced.
  `mcp/hackerone/server.py` and the skill are short stand-ins.

Nothing here is run by the tests; they are read as data.
