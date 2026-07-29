# Third-Party Notices

`pi-guard` directly uses the following packages:

- `web-tree-sitter`, Copyright (c) Tree-sitter contributors, MIT License, https://github.com/tree-sitter/tree-sitter/tree/master/lib/binding_web
- `tree-sitter-bash`, Copyright (c) Max Brunsfeld and tree-sitter-bash contributors, MIT License, https://github.com/tree-sitter/tree-sitter-bash
- `@anthropic-ai/sandbox-runtime`, Copyright Anthropic PBC, Apache License 2.0, https://github.com/anthropic-experimental/sandbox-runtime

The Bash parser initialization approach in `src/bash-parser.ts` was informed by the MIT-licensed `@gotgenes/pi-permission-system` implementation:

- Source: https://www.npmjs.com/package/@gotgenes/pi-permission-system
- Copyright (c) 2026 MasuRii and Christopher D. Lasher
- License: MIT

The relevant approach is limited to locating the WebAssembly runtime/grammar, calling `Parser.init`, loading the Bash language, and assigning it to a parser. Its copyright notice and MIT license terms are preserved here; `LICENSE` covers `@heathehe/pi-guard` itself.
