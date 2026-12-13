// SPDX-License-Identifier: GPL-3.0-only
/**
 * The inspector's code view: a small tokenizer that both re-indents and colours JavaScript, CSS and
 * JSON. It exists because a captured body is usually minified (one 4 KB line) and prettier is
 * hundreds of KB for a panel that runs on a router-sized box.
 *
 * Two rules keep it honest:
 *
 * - The formatter only inserts whitespace. Strings, template literals, comments and regular
 *   expressions are copied byte for byte, so a body never comes back corrupted by a pretty-print.
 * - Layout and colour come from the same walk (`render`), so the plain text and the highlighted
 *   HTML cannot drift apart.
 *
 * Everything the highlighter emits is escaped first: a body is untrusted input and it reaches the
 * page through `v-html`.
 */

export type CodeLanguage = "js" | "css" | "json";

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;" };

function escapeHtml(text: string): string {
  return text.replace(/[&<>]/g, (char) => ESCAPES[char] ?? char);
}

/** Beyond this the body is shown as it arrived: re-indenting a megabyte freezes the tab. */
const FORMAT_LIMIT = 200 * 1024;

/** Tokens that hug whatever came before them. */
const HUG_BEFORE = new Set([",", ";", ")", "]", "}", ".", ":", "?"]);
/** Tokens after which no space is wanted. */
const HUG_AFTER = new Set(["(", "[", "{", "."]);

/** Keywords whose `(` is separated: `if (x)`, but `pick(x)`. */
const CONTROL = new Set([
  "if", "for", "while", "switch", "catch", "with", "return", "typeof", "await", "yield", "new",
  "in", "of", "do", "else", "delete", "void", "instanceof",
]);

type TokenKind = "ws" | "comment" | "string" | "number" | "keyword" | "ident" | "punct";

type Token = { kind: TokenKind; text: string };

/** A stretch of text with the class that colours it (none for plain text and punctuation). */
type Span = { text: string; cls?: string };

type Rendered = Span[][];

const JS_KEYWORDS = new Set([
  "async", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default",
  "delete", "do", "else", "export", "extends", "false", "finally", "for", "from", "function", "if",
  "import", "in", "instanceof", "let", "new", "null", "of", "return", "static", "super", "switch",
  "this", "throw", "true", "try", "typeof", "undefined", "var", "void", "while", "with", "yield",
]);

/** After these, a `/` opens a regular expression rather than a division. */
const REGEX_PREFIX = new Set([
  "", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "~",
  "^", "return", "typeof", "case", "in", "of", "delete", "void", "new", "instanceof", "yield", "await",
]);

const IDENT_START = /[A-Za-z_$@]/;
const IDENT_PART = /[A-Za-z0-9_$.-]/;
const CSS_IDENT_START = /[A-Za-z_$@#-]/;
const CSS_IDENT_PART = /[A-Za-z0-9_$.#%-]/;

/**
 * Tokens of a JavaScript body. It is a scanner, not a parser: it knows where strings, comments and
 * regex literals end, which is all the formatter needs to leave their contents alone.
 */
function tokenizeJs(source: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;

  const previous = () => {
    for (let back = tokens.length - 1; back >= 0; back -= 1) {
      if (tokens[back].kind !== "ws" && tokens[back].kind !== "comment") return tokens[back].text;
    }
    return "";
  };

  while (index < source.length) {
    const char = source[index];
    const next = source[index + 1];

    if (/\s/.test(char)) {
      let end = index;
      while (end < source.length && /\s/.test(source[end])) end += 1;
      tokens.push({ kind: "ws", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (char === "/" && next === "/") {
      let end = index;
      while (end < source.length && source[end] !== "\n") end += 1;
      tokens.push({ kind: "comment", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (char === "/" && next === "*") {
      const close = source.indexOf("*/", index + 2);
      const end = close === -1 ? source.length : close + 2;
      tokens.push({ kind: "comment", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (char === '"' || char === "'" || char === "`") {
      let end = index + 1;
      while (end < source.length) {
        if (source[end] === "\\") {
          end += 2;
          continue;
        }
        if (source[end] === char) {
          end += 1;
          break;
        }
        end += 1;
      }
      tokens.push({ kind: "string", text: source.slice(index, Math.min(end, source.length)) });
      index = end;
      continue;
    }

    if (char === "/" && REGEX_PREFIX.has(previous())) {
      let end = index + 1;
      let inClass = false;
      let closed = false;
      while (end < source.length) {
        const current = source[end];
        if (current === "\\") {
          end += 2;
          continue;
        }
        if (current === "\n") break;
        if (current === "[") inClass = true;
        else if (current === "]") inClass = false;
        else if (current === "/" && !inClass) {
          end += 1;
          closed = true;
          break;
        }
        end += 1;
      }
      if (closed) {
        while (end < source.length && /[a-z]/.test(source[end])) end += 1;
        tokens.push({ kind: "string", text: source.slice(index, end) });
        index = end;
        continue;
      }
    }

    if (/[0-9]/.test(char) || (char === "." && /[0-9]/.test(next ?? ""))) {
      let end = index;
      while (end < source.length) {
        const current = source[end];
        if (/[0-9a-fA-FxXbBoO]/.test(current)) {
          end += 1;
          continue;
        }
        if (current === "." || current === "_") {
          end += 1;
          continue;
        }
        if ((current === "+" || current === "-") && /[eE]/.test(source[end - 1] ?? "")) {
          end += 1;
          continue;
        }
        break;
      }
      tokens.push({ kind: "number", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (IDENT_START.test(char)) {
      let end = index + 1;
      while (end < source.length && IDENT_PART.test(source[end])) end += 1;
      const text = source.slice(index, end);
      tokens.push({ kind: JS_KEYWORDS.has(text) ? "keyword" : "ident", text });
      index = end;
      continue;
    }

    // Two-character operators stay together so the formatter never splits `=>` or `&&`.
    const pair = source.slice(index, index + 2);
    if (
      ["=>", "==", "!=", "<=", ">=", "&&", "||", "?.", "??", "++", "--", "+=", "-=", "*=", "/=", "%="]
        .includes(pair)
    ) {
      tokens.push({ kind: "punct", text: pair });
      index += 2;
      continue;
    }

    tokens.push({ kind: "punct", text: char });
    index += 1;
  }

  return tokens;
}

/** Tokens of a CSS body: comments and strings whole, everything else split into short runs. */
function tokenizeCss(source: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;

  while (index < source.length) {
    const char = source[index];
    const next = source[index + 1];

    if (/\s/.test(char)) {
      let end = index;
      while (end < source.length && /\s/.test(source[end])) end += 1;
      tokens.push({ kind: "ws", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (char === "/" && next === "*") {
      const close = source.indexOf("*/", index + 2);
      const end = close === -1 ? source.length : close + 2;
      tokens.push({ kind: "comment", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (char === '"' || char === "'") {
      let end = index + 1;
      while (end < source.length) {
        if (source[end] === "\\") {
          end += 2;
          continue;
        }
        if (source[end] === char) {
          end += 1;
          break;
        }
        end += 1;
      }
      tokens.push({ kind: "string", text: source.slice(index, Math.min(end, source.length)) });
      index = end;
      continue;
    }

    if (/[0-9]/.test(char) || (char === "." && /[0-9]/.test(next ?? ""))) {
      let end = index;
      while (end < source.length && /[0-9.%]/.test(source[end])) end += 1;
      while (end < source.length && /[a-zA-Z]/.test(source[end])) end += 1; // 12px, 1.5rem, 50vh
      tokens.push({ kind: "number", text: source.slice(index, end) });
      index = end;
      continue;
    }

    if (CSS_IDENT_START.test(char)) {
      let end = index + 1;
      while (end < source.length && CSS_IDENT_PART.test(source[end])) end += 1;
      tokens.push({ kind: "ident", text: source.slice(index, end) });
      index = end;
      continue;
    }

    tokens.push({ kind: "punct", text: char });
    index += 1;
  }

  return tokens;
}

/**
 * Walks the tokens inserting line breaks and indentation, and tags each stretch with the class that
 * colours it. Single source of truth for both the text and the HTML.
 */
function render(source: string, language: CodeLanguage): Rendered {
  if (language === "json") return renderJson(source);

  const tokens = language === "css" ? tokenizeCss(source) : tokenizeJs(source);
  const lines: Rendered = [];
  let line: Span[] = [];
  let depth = 0;
  let inBlock = false; // CSS: inside `{ … }`
  let inSelector = true; // CSS: before the `{` of the current rule
  let inValue = false; // CSS: past the `:` of the current declaration
  let previous = ""; // last written token, for spacing
  let pendingBreak = false;
  let sawSpace = false; // the source had whitespace before this token
  // CSS keeps the whitespace it was written with: there it separates selectors as much as words
  // (`.card .title` is not `.card.title`), so the formatter only normalizes the block structure.
  const keepSourceSpace = language === "css";

  const breakLine = () => {
    while (line.length && !line[line.length - 1].text.trim()) line.pop();
    lines.push(line);
    line = [];
    if (depth > 0) line.push({ text: "  ".repeat(depth) });
    previous = "";
    pendingBreak = false;
  };

  const write = (text: string, cls?: string) => {
    line.push(cls ? { text, cls } : { text });
    previous = text;
  };

  // A space between two tokens, unless one of them hugs.
  const separate = (text: string) => {
    const fromSource = sawSpace;
    sawSpace = false;
    if (!previous) return;

    if (keepSourceSpace) {
      if (!fromSource || [",", ";", "}", ")"].includes(text)) return;
      const lastCss = line[line.length - 1];
      if (!lastCss || /\s$/.test(lastCss.text)) return;
      line.push({ text: " " });
      return;
    }

    if (HUG_AFTER.has(previous) || HUG_BEFORE.has(text)) return;
    // `pick(x)` is a call; `if (x)` is a control statement.
    if (text === "(" && /[A-Za-z0-9_$]$/.test(previous) && !CONTROL.has(previous)) return;
    const last = line[line.length - 1];
    if (!last || /\s$/.test(last.text)) return;
    line.push({ text: " " });
  };

  for (const token of tokens) {
    if (token.kind === "ws") {
      sawSpace = true;
      continue;
    }
    const text = token.text;

    if (token.kind === "comment") {
      if (text.includes("\n")) {
        text.split("\n").forEach((part) => {
          breakLine();
          write(part.trim(), "tok-com");
        });
        breakLine();
        continue;
      }
      separate(text);
      write(text, "tok-com");
      if (text.startsWith("//") || language === "css") pendingBreak = true;
      continue;
    }

    if (pendingBreak && ![";", ",", ")", "]", "else", "catch", "finally"].includes(text)) {
      breakLine();
    }

    if (text === "{") {
      separate(text);
      // `selector{` is legal but unreadable: in CSS the brace always gets its space.
      if (keepSourceSpace) {
        const tail = line[line.length - 1];
        if (tail && !/\s$/.test(tail.text)) line.push({ text: " " });
      }
      write("{", "tok-punct");
      depth += 1;
      inBlock = language === "css";
      inSelector = false;
      inValue = false;
      breakLine();
      continue;
    }

    if (text === "}") {
      depth = Math.max(0, depth - 1);
      breakLine();
      write("}", "tok-punct");
      inBlock = false;
      inSelector = true;
      inValue = false;
      pendingBreak = true;
      continue;
    }

    if (text === ";") {
      write(";", "tok-punct");
      inValue = false;
      pendingBreak = true;
      continue;
    }

    if (text === ":") {
      write(":", "tok-punct");
      if (language === "css" && inBlock) {
        line.push({ text: " " });
        inValue = true;
      }
      continue;
    }

    if (text === ",") {
      write(",", "tok-punct");
      line.push({ text: " " });
      continue;
    }

    let cls: string | undefined = undefined;
    if (token.kind === "string") cls = "tok-str";
    else if (token.kind === "number") cls = "tok-num";
    else if (token.kind === "keyword") cls = "tok-kw";
    else if (language === "css") {
      if (text.startsWith("@")) cls = "tok-at";
      else if (inBlock && !inValue) cls = "tok-prop";
      else if (inSelector) cls = "tok-sel";
      else cls = "tok-id";
    } else if (token.kind === "ident") {
      cls = "tok-id";
    }

    separate(text);
    write(text, cls ?? (language === "js" ? "tok-punct" : undefined));
  }

  breakLine();
  return lines.filter((spans, index) => spans.length > 0 || index === 0);
}

function renderJson(source: string): Rendered {
  let formatted = source;
  try {
    formatted = JSON.stringify(JSON.parse(source), null, 2);
  } catch {
    // Not valid JSON: shown as it came in.
  }
  const pattern =
    /("(?:[^"\\]|\\.)*")(\s*:)|("(?:[^"\\]|\\.)*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b/g;

  return formatted.split("\n").map((line) => {
    const spans: Span[] = [];
    let last = 0;
    for (const match of line.matchAll(pattern)) {
      const start = match.index ?? 0;
      if (start > last) spans.push({ text: line.slice(last, start) });
      if (match[1]) {
        spans.push({ text: match[1], cls: "tok-prop" });
        spans.push({ text: match[2], cls: "tok-punct" });
      } else if (match[3]) spans.push({ text: match[3], cls: "tok-str" });
      else if (match[4]) spans.push({ text: match[4], cls: "tok-num" });
      else if (match[5]) spans.push({ text: match[5], cls: "tok-kw" });
      last = start + match[0].length;
    }
    if (last < line.length) spans.push({ text: line.slice(last) });
    return spans;
  });
}

/** The body re-indented, as plain text. Same layout as [`highlightCode`]. */
export function formatCode(source: string, language: CodeLanguage): string {
  if (source.length > FORMAT_LIMIT) return source;
  return render(source, language)
    .map((spans) => spans.map((span) => span.text).join(""))
    .join("\n");
}

/** The same body as HTML with `tok-*` spans. Every span is escaped: the body is untrusted. */
export function highlightCode(source: string, language: CodeLanguage): string {
  if (source.length > FORMAT_LIMIT) {
    return `<span class="tok-plain">${escapeHtml(source)}</span>`;
  }
  return render(source, language)
    .map((spans) =>
      spans
        .map((span) =>
          span.cls ? `<span class="${span.cls}">${escapeHtml(span.text)}</span>` : escapeHtml(span.text),
        )
        .join(""),
    )
    .join("\n");
}

/** Which highlighter a body wants, from its `Content-Type`. `null` means "no code view". */
export function codeLanguageFor(contentType: string | null | undefined): CodeLanguage | null {
  const value = (contentType ?? "").toLowerCase();
  if (value.includes("json")) return "json";
  if (value.includes("css")) return "css";
  if (value.includes("javascript") || value.includes("ecmascript") || value.includes("typescript")) return "js";
  return null;
}

/** `data:` URL for text the panel draws as an image, such as an SVG. UTF-8 safe. */
export function textDataUrl(mime: string, text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `data:${mime};base64,${btoa(binary)}`;
}

/** `data:` URL for the base64 the core already sent for a binary body. */
export function binaryDataUrl(mime: string, base64: string): string {
  return `data:${mime};base64,${base64}`;
}
