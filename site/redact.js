export const MAX_INPUT = 1024 * 1024;
export const MAX_TERMS = 100;
const MAX_TERM_LENGTH = 512;
const MAX_MATCHES = 100_000;

const label = String.raw`(?:[\w.-]+[_-])?(?:password|passwd|pwd|passphrase|secret|(?:client|consumer|app|webhook)[_-]?secret|(?:api|access|secret|private|signing|encryption|subscription|account)[_-]?key(?:[_-]?id)?|(?:auth|access|refresh|id|session|csrf|bearer)[_-]?token|token|session[_-]?id|authorization|(?:set[-_])?cookie)`;
const bareValue = String.raw`[^\s,;}&\]]+`;
const extension = String.raw`(?:[ \t]*(?:ext\.?|x|#)[ \t]*\d{1,8})?`;
const numericValue = String.raw`[+*-]?[\d(*xX][\d()./*xX-]*(?:[ \t\u00a0\u202f]+[\d(*][\d()./*xX-]*)*${extension}`;
const numericOrBare = String.raw`(?:${numericValue}(?![^\s,;}&\]])|${bareValue})`;

function field(names, unquoted = bareValue) {
  return new RegExp(String.raw`(?<![\w.-])${names}["']?[ \t]*(?:=|:)[ \t]*(?:"(?<double>[^"\\\r\n]*(?:\\[^\r\n][^"\\\r\n]*)*)"|'(?<single>[^'\\\r\n]*(?:\\[^\r\n][^'\\\r\n]*)*)'|(?<value>${unquoted}))`, 'dgi');
}

const personalField = (names, unquoted) => field(String.raw`(?:[\w.-]+[_.-])?(?:${names})`, unquoted);
const replacement = (kind) => `[REDACTED_${kind}]`;

const rules = [
  // Separate header handling so a log line with multiple cookies is fully scrubbed.
  ['COOKIE', /(?:^|[\s\[{,])(?:set-cookie|cookie)[ \t]*:[ \t]*(?<value>[^\r\n]+)/dgi],
  ['CREDENTIAL', /(?<![\w-])(?:authorization|proxy-authorization)[ \t]*:[ \t]*(?<value>[^\r\n]+)/dgi],
  ['CREDENTIAL', field(label)],
  ['CARD', personalField(String.raw`(?:credit[ _-]?|debit[ _-]?|payment[ _-]?)?card[ _-]?(?:number|no|pan|last[ _-]?(?:4|four))|pan`, numericOrBare)],
  ['CARD_SECURITY', personalField(String.raw`cvv2?|cvc2?|(?:card[ _-]?)?security[ _-]?code|(?:card|debit|atm)[ _-]?pin|card[ _-]?(?:exp|expir(?:y|ation))(?:[ _-]?date)?`, numericOrBare)],
  ['PHONE', personalField(String.raw`(?:phone|telephone|mobile|cell[ _-]?phone|fax)(?:[ _-]?(?:number|no))?`, numericOrBare)],
  ['SSN', personalField(String.raw`ssn|social[ _-]?security(?:[ _-]?number)?`, numericOrBare)],
  ['BANK', personalField(String.raw`(?:bank[ _-]?)?account[ _-]?(?:number|no)|(?:bank[ _-]?)?routing[ _-]?(?:number|no)|iban`, String.raw`(?:[A-Z]{2}\d{2}(?:[ \t]?[A-Z0-9]{4}){2,7}(?:[ \t]?[A-Z0-9]{1,2})?(?![\w-])|${numericOrBare})`)],
  ['DOB', personalField(String.raw`dob|birth[ _-]?date|date[ _-]?of[ _-]?birth`)],
  ['CREDENTIAL', /\b(?:bearer|basic)[ \t]+(?<value>[A-Za-z0-9+/_~.-]+={0,2})/dgi],
  ['CREDENTIAL', /\b[a-z][a-z\d+.-]*:\/\/(?<value>[^\s/@?#"'<>]+)@/dgi],
  ['TOKEN', /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|(?:AKIA|ASIA)[A-Z0-9]{16})\b/g],
  ['TOKEN', /(?<![\w-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?![\w-])/g],
  ['EMAIL', /(?<![\p{L}\p{N}._%+\-])[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+/gu],
  ['IP', /\[[\da-f:.]{2,45}(?:%[\w.-]+)?\]|(?<![\w:.])[\da-f:.]{2,45}(?:%[\w.-]+)?(?![\w:.])/gi, isAddress],
  ['IP', /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g, isIPv4],
  ['SSN', /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g],
  ['PHONE', new RegExp(String.raw`(?<![\w+\-])\+[1-9](?:[ .-]?\(?\d\)?){7,14}${extension}(?![\w-])`, 'gi')],
  ['PHONE', new RegExp(String.raw`(?<![\w-])(?:1[ .-]?)?(?:\(\d{3}\)[ .-]?\d{3}[ .-]?\d{4}|\d{3}[ .-]\d{3}[ .-]\d{4})${extension}(?![\w-])`, 'gi')],
  ['CARD', /(?<![\d-])\d(?:[ \u00a0\u202f-]?\d){12,18}(?!\d|[ \u00a0\u202f-]\d)/g, isCard],
];

function isIPv4(value) {
  return value.split('.').every((part) => Number(part) <= 255);
}

function isAddress(value) {
  if (!value.includes(':')) return false;
  const address = value.replace(/^\[|\]$/g, '').split('%', 1)[0];
  try {
    // URL parsing validates IPv6 without making a network request.
    return new URL(`http://[${address}]/`).hostname.startsWith('[');
  } catch {
    return false;
  }
}

function isCard(value) {
  const digits = value.replace(/\D/g, '');
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if ((digits.length - 1 - i) % 2) digit *= 2;
    sum += digit > 9 ? digit - 9 : digit;
  }
  return sum % 10 === 0;
}

export function redact(input, custom = '') {
  if (input.length > MAX_INPUT) throw new Error('Input is too large. Split the log into smaller chunks.');
  if (custom.length > MAX_TERMS * (MAX_TERM_LENGTH + 2)) throw new Error('Custom entries are too long.');
  const terms = [...new Set(custom.split(/\r?\n/).filter((term) => term.trim()))];
  if (terms.length > MAX_TERMS || terms.some((term) => term.length > MAX_TERM_LENGTH)) {
    throw new Error(`Use up to ${MAX_TERMS} custom entries of at most ${MAX_TERM_LENGTH} characters each.`);
  }

  const ranges = [];
  const add = (start, end, kind) => {
    if (ranges.length >= MAX_MATCHES) throw new Error('Too many matches. Split the log into smaller chunks.');
    ranges.push({ start, end, kind });
  };

  // If a key is truncated, redact from its opening marker to the end of input.
  const beginKey = /-----BEGIN ([A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----/gi;
  for (let match; (match = beginKey.exec(input));) {
    const endMarker = `-----END ${match[1]}-----`;
    const close = input.indexOf(endMarker, beginKey.lastIndex);
    const end = close === -1 ? input.length : close + endMarker.length;
    add(match.index, end, 'PRIVATE_KEY');
    beginKey.lastIndex = end;
  }

  for (const [kind, pattern, validate] of rules) {
    for (const match of input.matchAll(pattern)) {
      if (validate && !validate(match[0])) continue;
      const groups = match.indices?.groups;
      const [start, end] = groups?.value ?? groups?.double ?? groups?.single ?? [match.index, match.index + match[0].length];
      if (start < end) add(start, end, kind);
    }
  }

  for (const term of terms) {
    // Include overlapping occurrences, e.g. "aba" in "ababa".
    for (let start = input.indexOf(term); start !== -1; start = input.indexOf(term, start + 1)) {
      add(start, start + term.length, 'CUSTOM');
    }
  }

  // Find every match in the original text and merge overlaps before replacing.
  ranges.sort((a, b) => a.start - b.start || b.end - a.end);
  const parts = [];
  let cursor = 0;
  let count = 0;
  for (let i = 0; i < ranges.length; i++) {
    const { start, kind } = ranges[i];
    let { end } = ranges[i];
    while (i + 1 < ranges.length && ranges[i + 1].start < end) {
      end = Math.max(end, ranges[++i].end);
    }
    parts.push(input.slice(cursor, start), replacement(kind));
    cursor = end;
    count++;
  }
  parts.push(input.slice(cursor));
  return { text: parts.join(''), count };
}