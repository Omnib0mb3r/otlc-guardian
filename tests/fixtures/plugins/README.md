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
  `mcp/hackerone/server.py` and the skill are short stand-ins. Each
  `userConfig` entry carries a `description`, which Claude Code 2.1.330
  requires before it installs the plugin, so the same folder serves the
  tests and a real install from a local marketplace.

Nothing here is run by the tests; they are read as data.

## Licence of the copied file

`bundle/scripts/install.sh` is copied from Claude-BugHunter under its MIT licence:

```
MIT License

Copyright (c) 2026 Sachin Sharma

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
