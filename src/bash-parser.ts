import { fileURLToPath } from "node:url";
import { Parser, Language, type Node as SyntaxNode } from "web-tree-sitter";

export interface BashCommand { name: string; words: string[]; text: string; }
export interface BashAnalysis { commands: BashCommand[]; source: string; }

let parserPromise: Promise<Parser> | undefined;

async function createParser(): Promise<Parser> {
  const runtimeWasm = fileURLToPath(import.meta.resolve("web-tree-sitter/web-tree-sitter.wasm"));
  const bashWasm = fileURLToPath(import.meta.resolve("tree-sitter-bash/tree-sitter-bash.wasm"));
  await Parser.init({ locateFile: () => runtimeWasm });
  const language = await Language.load(bashWasm);
  return new Parser().setLanguage(language);
}

export function initializeBashParser(): Promise<Parser> { return parserPromise ??= createParser(); }
export function resetBashParserForTests(): void { parserPromise = undefined; }

function walk(node: SyntaxNode, source: string, commands: BashCommand[]): void {
  if (node.type === "command") {
    const nameNode = node.childForFieldName("name") ?? node.namedChildren[0];
    const name = nameNode?.text ?? "";
    const words = node.namedChildren.filter((child) => child !== nameNode).map((child) => child.text);
    commands.push({ name, words, text: node.text });
  }
  for (const child of node.namedChildren) walk(child, source, commands);
}

export async function analyzeBash(source: string): Promise<BashAnalysis> {
  const parser = await initializeBashParser();
  parser.reset();
  const tree = parser.parse(source);
  if (!tree) throw new Error("tree-sitter returned no syntax tree");
  try {
    if (tree.rootNode.hasError) throw new Error("invalid Bash syntax");
    const commands: BashCommand[] = [];
    walk(tree.rootNode, source, commands);
    return { commands, source };
  } finally { tree.delete(); }
}
