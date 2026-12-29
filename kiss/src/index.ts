import type { GPUIElement, GPUIStyle } from "../../types/gpui";

type KISSProperty = keyof GPUIStyle;

export interface KISSRule {
  selector: string;
  style: Readonly<GPUIStyle>;
}

export interface KISSTheme {
  name: string;
  target: "gpui";
  tokens: Readonly<Record<string, string>>;
  rules: readonly KISSRule[];
}

export interface KISSAPI {
  parse(source: string): KISSTheme;
  apply(theme: KISSTheme, elements: readonly GPUIElement[]): readonly GPUIElement[];
  theme(source: string, elements: readonly GPUIElement[]): readonly GPUIElement[];
  query(elements: readonly GPUIElement[], selector: string): readonly GPUIElement[];
  mutate(
    elements: readonly GPUIElement[],
    selector: string,
    update: (element: GPUIElement) => GPUIElement,
  ): readonly GPUIElement[];
  hook(
    elements: readonly GPUIElement[],
    selector: string,
    listener: (element: GPUIElement) => void | (() => void),
  ): () => void;
}

interface Token {
  kind: "word" | "string" | "number" | "symbol";
  value: string;
  line: number;
}

const properties: Readonly<Record<string, KISSProperty>> = {
  background: "background",
  color: "color",
  border: "borderColor",
  radius: "borderRadius",
  padding: "padding",
  gap: "gap",
  "font-size": "fontSize",
  "font-weight": "fontWeight",
  opacity: "opacity",
};

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let offset = 0;
  let line = 1;
  while (offset < source.length) {
    const char = source[offset]!;
    if (/\s/.test(char)) {
      if (char === "\n") line++;
      offset++;
      continue;
    }
    if (char === "#" || (char === "/" && source[offset + 1] === "/")) {
      while (offset < source.length && source[offset] !== "\n") offset++;
      continue;
    }
    if (char === '"') {
      const startLine = line;
      const start = offset++;
      let escaped = false;
      while (offset < source.length) {
        const current = source[offset++]!;
        if (current === "\n") line++;
        if (!escaped && current === '"') break;
        escaped = current === "\\" && !escaped;
        if (current !== "\\") escaped = false;
      }
      try {
        const value: unknown = JSON.parse(source.slice(start, offset));
        if (typeof value !== "string") throw new Error("not a string");
        tokens.push({ kind: "string", value, line: startLine });
      } catch {
        throw new SyntaxError(`Invalid string on line ${startLine}`);
      }
      continue;
    }
    const number = source.slice(offset).match(/^-?(?:\d+\.\d+|\d+)/)?.[0];
    if (number) {
      tokens.push({ kind: "number", value: number, line });
      offset += number.length;
      continue;
    }
    if ("{}[]".includes(char)) {
      tokens.push({ kind: "symbol", value: char, line });
      offset++;
      continue;
    }
    const word = source.slice(offset).match(/^[\$A-Za-z_*][\w$*.-]*/)?.[0];
    if (word) {
      tokens.push({ kind: "word", value: word, line });
      offset += word.length;
      continue;
    }
    throw new SyntaxError(`Unexpected character ${JSON.stringify(char)} on line ${line}`);
  }
  return tokens;
}

class KISSParser {
  private cursor = 0;

  constructor(private readonly tokens: readonly Token[]) {}

  private peek(value?: string): Token | undefined {
    const token = this.tokens[this.cursor];
    return value === undefined || token?.value === value ? token : undefined;
  }

  private take(value?: string): Token {
    const token = this.tokens[this.cursor];
    if (!token || (value !== undefined && token.value !== value)) {
      throw new SyntaxError(`Expected ${value ?? "a value"} on line ${token?.line ?? 1}`);
    }
    this.cursor++;
    return token;
  }

  private scalar(): string | number {
    const token = this.take();
    if (token.kind === "string" || token.kind === "word") return token.value;
    if (token.kind === "number") return Number(token.value);
    throw new SyntaxError(`Expected a KISS value on line ${token.line}`);
  }

  parse(): KISSTheme {
    this.take("theme");
    const name = this.scalar();
    if (typeof name !== "string" || !name.trim()) throw new SyntaxError("Theme needs a name");
    this.take("{");
    let target: string | undefined;
    const tokens: Record<string, string> = {};
    const rules: KISSRule[] = [];
    while (!this.peek("}")) {
      const key = this.take().value;
      if (key === "target") {
        const value = this.scalar();
        if (typeof value !== "string") throw new SyntaxError("Theme target must be text");
        target = value;
      } else if (key === "token") {
        const tokenName = this.scalar();
        const tokenValue = this.scalar();
        if (typeof tokenName !== "string" || typeof tokenValue !== "string") {
          throw new SyntaxError("Theme tokens need a name and string value");
        }
        if (tokens[tokenName] !== undefined) throw new SyntaxError(`Duplicate token ${tokenName}`);
        tokens[tokenName] = tokenValue;
      } else if (key === "rule") {
        rules.push(this.rule(tokens));
      } else {
        throw new SyntaxError(`Unknown theme directive ${key}`);
      }
    }
    this.take("}");
    if (this.peek()) throw new SyntaxError(`Unexpected value ${this.peek()!.value}`);
    if (target !== "gpui") throw new SyntaxError('Theme needs target "gpui"');
    return { name, target, tokens: Object.freeze(tokens), rules };
  }

  private rule(tokens: Readonly<Record<string, string>>): KISSRule {
    const selector = this.scalar();
    if (typeof selector !== "string" || !selector.trim()) {
      throw new SyntaxError("Rule needs a selector");
    }
    this.take("{");
    const style: GPUIStyle = {};
    while (!this.peek("}")) {
      const property = this.take().value;
      const mapped = properties[property];
      if (!mapped) throw new SyntaxError(`Unknown style property ${property}`);
      const values: Array<string | number> = [];
      while (!this.peek("}") && !properties[this.peek()!.value]) {
        values.push(this.scalar());
      }
      if (!values.length) throw new SyntaxError(`Property ${property} needs a value`);
      const resolved = values.map((value) =>
        typeof value === "string" && value.startsWith("$")
          ? (tokens[value.slice(1)] ??
            (() => {
              throw new SyntaxError(`Unknown theme token ${value}`);
            })())
          : value,
      );
      if (mapped === "padding") {
        if (resolved.some((value) => typeof value !== "number") || resolved.length > 4) {
          throw new SyntaxError("padding takes one to four numbers");
        }
        style.padding = resolved as number[];
      } else if (
        mapped === "borderRadius" ||
        mapped === "gap" ||
        mapped === "fontSize" ||
        mapped === "opacity"
      ) {
        if (typeof resolved[0] !== "number" || resolved.length !== 1) {
          throw new SyntaxError(`${property} takes one number`);
        }
        style[mapped] = resolved[0];
      } else if (mapped === "fontWeight") {
        if (
          resolved.length !== 1 ||
          (typeof resolved[0] !== "number" && typeof resolved[0] !== "string")
        ) {
          throw new SyntaxError("font-weight takes one text or numeric value");
        }
        style.fontWeight = resolved[0];
      } else {
        if (typeof resolved[0] !== "string" || resolved.length !== 1) {
          throw new SyntaxError(`${property} takes one color string`);
        }
        style[mapped] = resolved[0];
      }
    }
    this.take("}");
    return { selector, style: Object.freeze(style) };
  }
}

interface TreeNode {
  element: GPUIElement;
  parent?: TreeNode;
  siblings: readonly TreeNode[];
  index: number;
  children: TreeNode[];
}

function childElements(element: GPUIElement): readonly GPUIElement[] {
  return element.type === "row" || element.type === "column" || element.type === "section"
    ? element.children
    : [];
}

function makeTree(elements: readonly GPUIElement[], parent?: TreeNode): TreeNode[] {
  const nodes: TreeNode[] = elements.map((element, index) => ({
    element,
    parent,
    siblings: [],
    index,
    children: [],
  }));
  for (const node of nodes) {
    node.siblings = nodes;
    node.children = makeTree(childElements(node.element), node);
  }
  return nodes;
}

function splitSelector(selector: string): { parts: string[]; combinators: string[] } {
  const parts: string[] = [];
  const combinators: string[] = [];
  let current = "";
  let depth = 0;
  let quote = "";
  let pendingSpace = false;
  for (let index = 0; index < selector.length; index++) {
    const char = selector[index]!;
    if (quote) {
      current += char;
      if (char === quote && selector[index - 1] !== "\\") quote = "";
      continue;
    }
    if ((char === '"' || char === "'") && depth > 0) {
      quote = char;
      current += char;
      continue;
    }
    if (char === "(" || char === "[") depth++;
    if (char === ")" || char === "]") depth--;
    if (depth === 0 && /\s/.test(char)) {
      if (current.trim()) pendingSpace = true;
      continue;
    }
    if (depth === 0 && (char === ">" || char === "+" || char === "~")) {
      if (current.trim()) parts.push(current.trim());
      current = "";
      if (parts.length > combinators.length) combinators.push(char);
      else combinators[combinators.length - 1] = char;
      pendingSpace = false;
      continue;
    }
    if (pendingSpace && current.trim()) {
      parts.push(current.trim());
      current = "";
      combinators.push(" ");
    }
    pendingSpace = false;
    current += char;
  }
  if (current.trim()) parts.push(current.trim());
  if (parts.length === 0 || combinators.length !== parts.length - 1) {
    throw new SyntaxError(`Invalid KISS selector ${selector}`);
  }
  return { parts, combinators };
}

function nthMatches(index: number, expression: string): boolean {
  const value = expression.trim().toLowerCase().replace(/\s+/g, "");
  if (value === "odd") return index % 2 === 1;
  if (value === "even") return index % 2 === 0;
  if (/^[+-]?\d+$/.test(value)) return index === Number(value) - 1;
  const match = value.match(/^([+-]?\d*)n(?:([+-]\d+))?$/);
  if (!match) return false;
  const rawA = match[1] ?? "1";
  const a = rawA === "" || rawA === "+" ? 1 : rawA === "-" ? -1 : Number(rawA);
  const b = Number(match[2] ?? 0);
  const position = index + 1 - b;
  return a === 0 ? position === 0 : position / a >= 0 && Number.isInteger(position / a);
}

function selectorGroups(selector: string): string[] {
  const groups: string[] = [];
  let start = 0;
  let depth = 0;
  let quote = "";
  for (let index = 0; index < selector.length; index++) {
    const char = selector[index]!;
    if (quote) {
      if (char === quote && selector[index - 1] !== "\\") quote = "";
      continue;
    }
    if ((char === '"' || char === "'") && depth > 0) quote = char;
    else if (char === "(" || char === "[") depth++;
    else if (char === ")" || char === "]") depth--;
    else if (char === "," && depth === 0) {
      groups.push(selector.slice(start, index).trim());
      start = index + 1;
    }
  }
  groups.push(selector.slice(start).trim());
  if (groups.some((group) => !group)) throw new SyntaxError(`Invalid KISS selector ${selector}`);
  return groups;
}

function elementText(element: GPUIElement): string {
  if (element.type === "text") return element.text;
  if ("label" in element && typeof element.label === "string") return element.label;
  return childElements(element).map(elementText).join(" ");
}

function hasRelativeMatch(node: TreeNode, selector: string, depth: number): boolean {
  const query = selector.trim();
  if (query.startsWith(">")) {
    const childSelector = query.slice(1).trim();
    return node.children.some((child) => matchesSelector(child, childSelector, depth + 1));
  }
  if (query.startsWith("+")) {
    const next = node.siblings[node.index + 1];
    return next !== undefined && matchesSelector(next, query.slice(1).trim(), depth + 1);
  }
  if (query.startsWith("~")) {
    return node.siblings
      .slice(node.index + 1)
      .some((sibling) => matchesSelector(sibling, query.slice(1).trim(), depth + 1));
  }
  return queryNodes(node.children, query, depth + 1).length > 0;
}

function attrValue(element: GPUIElement, name: string): unknown {
  if (name === "class") return element.className;
  return (element as unknown as Readonly<Record<string, unknown>>)[name];
}

function matchesCompound(node: TreeNode, compound: string, depth = 0): boolean {
  if (!compound || depth > 8) return false;
  const element = node.element;
  const base = compound.replace(/:([\w-]+)(?:\(([^()]*(?:\([^()]*\)[^()]*)*)\))?/g, "");
  const type = base.match(/^[a-z][\w-]*/i)?.[0];
  if (type && type.toLowerCase() !== element.type.toLowerCase()) return false;
  const id = base.match(/#([\w-]+)/)?.[1];
  if (id && element.id !== id) return false;
  const classNames = [...base.matchAll(/\.([\w-]+)/g)].map((match) => match[1]!);
  const classes = new Set((element.className ?? "").split(/\s+/).filter(Boolean));
  if (!classNames.every((name) => classes.has(name))) return false;
  const attrs = [
    ...compound.matchAll(
      /\[([\w-]+)(?:\s*(=|~=|\|=|\^=|\$=|\*=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]+)))?\]/g,
    ),
  ];
  for (const attr of attrs) {
    const actual = attrValue(element, attr[1]!);
    if (attr[2] === undefined) {
      if (actual === undefined || actual === false) return false;
      continue;
    }
    const wanted = attr[3] ?? attr[4] ?? attr[5] ?? "";
    if (actual === undefined || actual === null) return false;
    const value = String(actual);
    const expected =
      attr[2] === "="
        ? value === wanted
        : attr[2] === "~="
          ? value.split(/\s+/).includes(wanted)
          : attr[2] === "|="
            ? value === wanted || value.startsWith(`${wanted}-`)
            : attr[2] === "^="
              ? value.startsWith(wanted)
              : attr[2] === "$="
                ? value.endsWith(wanted)
                : value.includes(wanted);
    if (!expected) return false;
  }
  for (const pseudo of compound.matchAll(/:([\w-]+)(?:\(([^()]*(?:\([^()]*\)[^()]*)*)\))?/g)) {
    const name = pseudo[1]!.toLowerCase();
    const argument = pseudo[2] ?? "";
    const children = childElements(element);
    const sameType = node.siblings.filter((sibling) => sibling.element.type === element.type);
    const sameTypeIndex = sameType.findIndex((sibling) => sibling.index === node.index);
    const content = elementText(element);
    const phrase = argument.replace(/^["']|["']$/g, "");
    const ok =
      name === "root"
        ? !node.parent
        : name === "scope"
          ? true
          : name === "empty"
            ? children.length === 0
            : name === "parent"
              ? children.length > 0
              : name === "blank"
                ? content.trim().length === 0
                : name === "first-child"
                  ? node.index === 0
                  : name === "last-child"
                    ? node.index === node.siblings.length - 1
                    : name === "only-child"
                      ? node.siblings.length === 1
                      : name === "nth-child"
                        ? nthMatches(node.index, argument)
                        : name === "nth-last-child"
                          ? nthMatches(node.siblings.length - node.index - 1, argument)
                          : name === "first-of-type"
                            ? sameTypeIndex === 0
                            : name === "last-of-type"
                              ? sameTypeIndex === sameType.length - 1
                              : name === "only-of-type"
                                ? sameType.length === 1
                                : name === "nth-of-type"
                                  ? nthMatches(sameTypeIndex, argument)
                                  : name === "nth-last-of-type"
                                    ? nthMatches(sameType.length - sameTypeIndex - 1, argument)
                                    : name === "disabled"
                                      ? attrValue(element, "disabled") === true
                                      : name === "enabled"
                                        ? attrValue(element, "disabled") !== true
                                        : name === "checked"
                                          ? attrValue(element, "value") === true
                                          : name === "focused" || name === "focus"
                                            ? attrValue(element, "focused") === true
                                            : name === "hovered" || name === "hover"
                                              ? attrValue(element, "hovered") === true
                                              : name === "visible"
                                                ? attrValue(element, "hidden") !== true &&
                                                  element.style?.opacity !== 0
                                                : name === "hidden"
                                                  ? attrValue(element, "hidden") === true ||
                                                    element.style?.opacity === 0
                                                  : name === "contains" || name === "has-text"
                                                    ? content
                                                        .toLowerCase()
                                                        .includes(phrase.toLowerCase())
                                                    : name === "text"
                                                      ? content === phrase
                                                      : name === "not"
                                                        ? !matchesSelector(
                                                            node,
                                                            argument,
                                                            depth + 1,
                                                          )
                                                        : name === "is" || name === "where"
                                                          ? selectorGroups(argument).some((part) =>
                                                              matchesSelector(
                                                                node,
                                                                part,
                                                                depth + 1,
                                                              ),
                                                            )
                                                          : name === "has"
                                                            ? hasRelativeMatch(
                                                                node,
                                                                argument,
                                                                depth + 1,
                                                              )
                                                            : false;
    if (!ok) return false;
  }
  return true;
}

function matchesSelector(node: TreeNode, selector: string, depth = 0): boolean {
  if (depth > 8) return false;
  const groups = selectorGroups(selector);
  if (groups.length > 1) return groups.some((group) => matchesSelector(node, group, depth + 1));
  const { parts, combinators } = splitSelector(selector);
  const matchAt = (current: TreeNode | undefined, partIndex: number): boolean => {
    if (!current || !matchesCompound(current, parts[partIndex]!, depth + 1)) return false;
    if (partIndex === 0) return true;
    const combinator = combinators[partIndex - 1]!;
    if (combinator === ">") return matchAt(current.parent, partIndex - 1);
    if (combinator === "+") return matchAt(current.siblings[current.index - 1], partIndex - 1);
    if (combinator === "~") {
      for (let index = current.index - 1; index >= 0; index--) {
        if (matchAt(current.siblings[index], partIndex - 1)) return true;
      }
      return false;
    }
    let parent = current.parent;
    while (parent) {
      if (matchAt(parent, partIndex - 1)) return true;
      parent = parent.parent;
    }
    return false;
  };
  return matchAt(node, parts.length - 1);
}

function queryNodes(nodes: readonly TreeNode[], selector: string, depth = 0): TreeNode[] {
  if (depth > 8) return [];
  const result: TreeNode[] = [];
  for (const node of nodes) {
    if (matchesSelector(node, selector, depth + 1)) result.push(node);
    result.push(...queryNodes(node.children, selector, depth + 1));
  }
  return result;
}

function applyTheme(theme: KISSTheme, elements: readonly GPUIElement[]): readonly GPUIElement[] {
  const roots = makeTree(elements);
  const visit = (nodes: readonly TreeNode[]): GPUIElement[] =>
    nodes.map((node) => {
      const element = node.element;
      let style: GPUIStyle = { ...(element.style ?? {}) };
      for (const rule of theme.rules) {
        if (matchesSelector(node, rule.selector)) style = { ...style, ...rule.style };
      }
      if (element.type === "row" || element.type === "column" || element.type === "section") {
        return {
          ...element,
          style,
          children: visit(node.children),
        };
      }
      return { ...element, style };
    });
  return visit(roots);
}

function mutateTree(
  elements: readonly GPUIElement[],
  selector: string,
  update: (element: GPUIElement) => GPUIElement,
): readonly GPUIElement[] {
  const visit = (nodes: readonly TreeNode[]): readonly GPUIElement[] =>
    nodes.map((node) => {
      const element = node.element;
      let next: GPUIElement = element;
      if (element.type === "row" || element.type === "column" || element.type === "section") {
        next = { ...element, children: visit(node.children) };
      }
      if (matchesSelector(node, selector)) return update(next);
      return next;
    });
  return visit(makeTree(elements));
}

export function createKISSAPI(): KISSAPI {
  const parse = (source: string): KISSTheme => {
    if (typeof source !== "string") throw new TypeError("KISS source must be a string");
    return new KISSParser(tokenize(source)).parse();
  };
  return {
    parse,
    apply: applyTheme,
    query(elements, selector) {
      if (!selector.trim()) throw new SyntaxError("KISS query needs a selector");
      return queryNodes(makeTree(elements), selector).map((node) => node.element);
    },
    mutate(elements, selector, update) {
      if (!selector.trim()) throw new SyntaxError("KISS mutation needs a selector");
      return mutateTree(elements, selector, update);
    },
    hook(elements, selector, listener) {
      const cleanups: Array<() => void> = [];
      for (const element of queryNodes(makeTree(elements), selector).map((node) => node.element)) {
        const cleanup = listener(element);
        if (cleanup) cleanups.push(cleanup);
      }
      return () => {
        for (const cleanup of cleanups.reverse()) cleanup();
      };
    },
    theme(source, elements) {
      return applyTheme(parse(source), elements);
    },
  };
}
