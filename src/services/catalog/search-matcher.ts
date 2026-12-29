/**
 * @fileoverview Literal word boundaries, exact compound aliases and pasted spellings for catalog filters.
 * @module services/catalog/search-matcher
 */
/**
 * At `lastIndex`, a word start: a letter or digit after any other character, or a camelCase hump,
 * an uppercase letter after a lowercase one or between an uppercase and a lowercase one.
 */
const WORD_START =
  /(?<![\p{L}\p{N}])(?=[\p{L}\p{N}])|(?<=\p{Ll})(?=\p{Lu})|(?<=\p{Lu})(?=\p{Lu}\p{Ll})/uy;
/** The next word start at or after `lastIndex`. */
const NEXT_WORD_START = new RegExp(WORD_START.source, 'gu');
/** At `lastIndex`, a digit. */
const DIGIT = /\p{N}/uy;
const WORD_LED = /^[\p{L}\p{N}]/u;
const DIGIT_ENDED = /\p{N}$/u;
const PREFIX_ELIGIBLE = /^\p{L}{4,}$/u;
const COMPOUND_RUN = /[\p{L}\p{M}\p{N}-]+/gu;
const LETTER_WORD = /^\p{L}[\p{L}\p{M}]*$/u;
function holdsAt(pattern: RegExp, text: string, index: number): boolean {
  pattern.lastIndex = index;
  return pattern.test(text);
}

/**
 * The filter-token test that every text filter shares, bound to one text. A lowercased token
 * starting with a letter or digit matches at a word start: the text start, after any other
 * character (`_` included), or at a camelCase hump in the original-case text (`dos` in ReDoS, `path`
 * in XPath). A token ending in a digit never matches before a digit (`79` skips RFC 793). A token
 * starting with punctuation (`.net`, `"<script>"`) matches anywhere. The search is literal, with
 * one-character boundary tests beside it and no pattern built from the token. After a rejected
 * occurrence it resumes at the next word start, so each run of word characters is passed once.
 * Tokens of at least four Unicode letters also match after one literal un or mis prefix at an
 * existing word start. Prefixes are never stripped recursively; spelling coincidences can match.
 */
export function tokenMatcher(text: string): (token: string) => boolean {
  /**
   * Lowercase with every code unit at its source position, so a boundary test reads the original
   * case at a match. U+0130 is the one character whose lowercase is longer (i + U+0307): it folds
   * to i here, and its lowercase folds to i in the token.
   */
  const folded = text.toLowerCase();
  const lower =
    folded.length === text.length ? folded : text.replaceAll('\u0130', 'i').toLowerCase();
  return (raw) => {
    const token = raw.replaceAll('i\u0307', 'i');
    let index = lower.indexOf(token);
    if (index === -1 || !WORD_LED.test(token)) return index !== -1;
    const digitEnded = DIGIT_ENDED.test(token);
    const prefixEligible = PREFIX_ELIGIBLE.test(token);
    while (index !== -1) {
      if (
        (holdsAt(WORD_START, text, index) ||
          (prefixEligible &&
            ((lower.slice(index - 2, index) === 'un' && holdsAt(WORD_START, text, index - 2)) ||
              (lower.slice(index - 3, index) === 'mis' &&
                holdsAt(WORD_START, text, index - 3))))) &&
        !(digitEnded && holdsAt(DIGIT, text, index + token.length))
      )
        return true;
      NEXT_WORD_START.lastIndex = index + 1;
      const next = NEXT_WORD_START.exec(text);
      if (!next) return false;
      index = lower.indexOf(token, next.index);
    }
    return false;
  };
}

/** Take maximal single-hyphen chains; digit-led or digit-ended components invalidate the chain. */
export function closedCompounds(text: string): Set<string> {
  const aliases = new Set<string>();
  if (!text.includes('-')) return aliases;
  for (const [run] of text.matchAll(COMPOUND_RUN)) {
    for (const segment of run.split(/-{2,}/)) {
      const compound = segment.replace(/^-|-$/g, '');
      if (!compound.includes('-')) continue;
      const words = compound.split('-');
      if (words.every((word) => LETTER_WORD.test(word)))
        aliases.add(words.join('').toLowerCase().replaceAll('i\u0307', 'i'));
    }
  }
  return aliases;
}

/** Keep the mutable set behind a read-only predicate. */
export function aliasMatcher(aliases: ReadonlySet<string>): (token: string) => boolean {
  return (token) => aliases.has(token.replaceAll('i\u0307', 'i'));
}

/** Preserve code-unit offsets for boundary checks, including on source camelCase. */
export function foldTypography(value: string): string {
  return value
    .replace(/[‐-―−]/gu, '-')
    .replace(/[‘’]/gu, "'")
    .replace(/[“”]/gu, '"');
}

/**
 * Strip wrappers at token edges, including the two ends of a quoted phrase. Require a word
 * or dotted name inside, leaving quoted markup, calls such as inet_addr() and punctuation literal.
 */
function unwrap(token: string): string {
  let start = 0;
  let end = token.length;
  while (start < end && /["'([{]/u.test(token.charAt(start))) start++;
  while (end > start && /["')\]}.;:,!?]/u.test(token.charAt(end - 1))) end--;
  const word = token.slice(start, end);
  return /^\.?[\p{L}\p{N}][\p{L}\p{M}\p{N}._+#'/-]*$/u.test(word) ? word : token;
}

/** Only eligible single joins change. A space in the source cannot bridge a field separator. */
function spaced(token: string): boolean {
  return (
    token.includes('-') &&
    token.split('-').every((part) => /^\p{L}\p{M}*\p{L}[\p{L}\p{M}]*$/u.test(part))
  );
}

/**
 * Keep raw aliases separate: only an ASCII hyphen in the original text makes a closed compound.
 * For a hyphenated filter, compare one space-normalized source instead of expanding combinations.
 */
export function spellingMatcher(
  text: string,
  alias?: (token: string) => boolean,
): (token: string) => boolean {
  const folded = foldTypography(text);
  const literal = tokenMatcher(folded);
  let joined: ReturnType<typeof tokenMatcher> | undefined;
  return (raw) => {
    const token = foldTypography(raw);
    if (literal(token) || alias?.(token)) return true;
    const word = unwrap(token);
    if (word !== token && (literal(word) || alias?.(word))) return true;
    if (!spaced(word)) return false;
    joined ??= tokenMatcher(folded.replaceAll('-', ' '));
    return joined(word.replaceAll('-', ' '));
  };
}

/** Reference search and vocabulary suggestions use the same source spellings. */
export function labelTokenMatcher(label: string): (token: string) => boolean {
  return spellingMatcher(label, aliasMatcher(closedCompounds(label)));
}
