// What a person sees of a page, as a list of text blocks, from its HTML (tests of S51).
// It is a small model of a browser, not one: it knows the elements and the CSS properties
// the approval pages can use.
//   * Hidden: script, style, title and head content, `hidden`, `display:none`, and the
//     content of a <details> that is not open, except its summary.
//   * White space collapses as in HTML unless the element preserves it (<pre>, or a rule or
//     style attribute with white-space pre, pre-wrap or break-spaces).
//   * A character that is invisible or changes text direction shows nothing. A blank that is
//     not U+0020 (a no-break space, U+2800) shows as a space. Blanks and line breaks at the
//     end of a line show nothing.
//   * With `marks`, an inline element that looks different from its surroundings is written
//     with delimiters, so a marker told apart from ordinary text only by its look counts as
//     different. An element looks different by its tag (code, mark, ...) or by a class or
//     style attribute whose rule sets a visible property.
// Text that CSS generates (`content`) is not modelled.
const HIDDEN = new Set(['head', 'title', 'style', 'script', 'template', 'noscript']);
const VOID = new Set(['meta', 'input', 'br', 'img', 'hr', 'link', 'wbr', 'col', 'area', 'base']);
const INLINE = new Set(['a', 'abbr', 'b', 'bdi', 'bdo', 'cite', 'code', 'data', 'em', 'i', 'kbd', 'mark', 'q', 's', 'samp', 'small', 'span', 'strong', 'sub', 'sup', 'time', 'u', 'var', 'wbr']);
const BOX_TAGS = new Set(['mark']);
const STYLED_TAGS = new Set(['b', 'cite', 'code', 'em', 'i', 'kbd', 'q', 's', 'samp', 'small', 'strong', 'sub', 'sup', 'u', 'var']);
const PRESERVES = /white-space(?:-collapse)?\s*:\s*(?:pre|pre-wrap|break-spaces|preserve)\s*(?:;|!|$)/;
const COLLAPSES = /white-space\s*:\s*(?:normal|nowrap|pre-line)\s*(?:;|!|$)/;
const BOX = /(?:^|;)\s*(?:background|border|outline|box-shadow)[\w-]*\s*:/;
const STYLED = /(?:^|;)\s*(?:color|font|text-decoration)[\w-]*\s*:/;
// A collapsible and a preserved space while a block is being built.
const SOFT = '\uE000', HARD = '\uE001';

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00A0' };
const decode = s => s.replace(/&(?:#x([0-9a-f]+)|#(\d+)|([a-z]+));/gi, (all, hex, dec, name) =>
  hex ? String.fromCodePoint(parseInt(hex, 16)) : dec ? String.fromCodePoint(Number(dec)) : ENTITIES[name.toLowerCase()] ?? all);

// The rules of the page's own style sheet, by their last simple selector.
function styleRules(html) {
  const rules = [];
  for (const [, sheet] of html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi))
    for (const [, selectors, body] of sheet.matchAll(/([^{}]+)\{([^{}]*)\}/g))
      for (const selector of selectors.split(',')) {
        const last = selector.trim().split(/[\s>+~]+/).at(-1);
        if (!last || /[:[@]/.test(last)) continue;
        rules.push({ tag: /^[a-z][\w-]*/i.exec(last)?.[0].toLowerCase(), classes: [...last.matchAll(/\.([\w-]+)/g)].map(m => m[1]), id: /#([\w-]+)/.exec(last)?.[1], body });
      }
  return rules;
}
const attribute = (attrs, name) => { const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(attrs); return m ? decode(m[1] ?? m[2] ?? m[3]) : undefined; };

function finishBlock(raw) {
  let s = raw.replace(/\uE000+/g, SOFT).replace(/^\uE000|\uE000$/g, '');
  s = s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, c => c === '\n' ? c : '');
  s = s.replace(/[\p{Zs}\u2800\uE000\uE001]/gu, ' ');
  // A blank at the end of a line shows nothing, also inside an element without a box.
  const lines = s.split('\n').map(line => line.replace(/ +(\u27E9*)$/u, '$1'));
  while (lines.length && lines.at(-1) === '') lines.pop();
  return lines.join('\n');
}

export function visibleBlocks(html, { marks = true } = {}) {
  const rules = styleRules(html), blocks = [];
  let current = '';
  const flush = () => { const block = finishBlock(current); if (block) blocks.push(block); current = ''; };
  const stack = [{ tag: '', hidden: false, closed: false, pre: false, end: '' }];
  const pop = () => { const e = stack.pop(); current += e.end; if (!INLINE.has(e.tag)) flush(); };
  for (const m of html.matchAll(/<!--[\s\S]*?-->|<![^>]*>|<(\/?)([a-zA-Z][\w-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>|[^<]+|</g)) {
    const top = stack.at(-1), tag = m[2]?.toLowerCase();
    if (tag === undefined) {
      if (m[0].startsWith('<!') || top.hidden || top.closed) continue;
      const text = decode(m[0]).replace(/\r\n?/g, '\n');
      current += top.pre ? text.replace(/[ \t\f]/g, HARD) : text.replace(/[ \t\n\f]+/g, SOFT);
      continue;
    }
    if (m[1]) { // an end tag closes the elements still open inside it
      if (stack.some(e => e.tag === tag)) { while (stack.at(-1).tag !== tag) pop(); pop(); }
      continue;
    }
    const attrs = m[3] ?? '', classes = (attribute(attrs, 'class') ?? '').split(/\s+/).filter(Boolean), id = attribute(attrs, 'id');
    const own = rules.filter(r => (!r.tag || r.tag === tag) && (!r.id || r.id === id) && r.classes.every(c => classes.includes(c)));
    const css = [...own.map(r => r.body), attribute(attrs, 'style') ?? ''].filter(Boolean).join(';');
    if (tag === 'br') { if (!top.hidden && !top.closed) current += '\n'; continue; }
    if (VOID.has(tag)) { if (!INLINE.has(tag) && tag !== 'input') flush(); continue; }
    const hidden = top.hidden || (top.closed && tag !== 'summary') || HIDDEN.has(tag) || /(?:^|\s)hidden(?:\s|=|$)/i.test(attrs) || /display\s*:\s*none/.test(css);
    const closed = tag === 'details' && !/(?:^|\s)open(?:\s|=|$)/i.test(attrs);
    const pre = PRESERVES.test(css) || (!COLLAPSES.test(css) && (tag === 'pre' || top.pre));
    if (!INLINE.has(tag)) flush();
    let end = '';
    if (marks && INLINE.has(tag) && !hidden) {
      const box = BOX_TAGS.has(tag) || BOX.test(css), styled = STYLED_TAGS.has(tag) || STYLED.test(css);
      if (box) { current += '\u27E6'; end = '\u27E7'; } else if (styled) { current += '\u27E8'; end = '\u27E9'; }
    }
    stack.push({ tag, hidden, closed, pre, end });
  }
  while (stack.length > 1) pop();
  flush();
  return blocks;
}
export const visibleText = html => visibleBlocks(html, { marks: false }).join('\n');
// What `page` shows where `reference` shows the text `marker`: the whole text there and,
// without what surrounds the marker, the text itself. Used to learn how a page words an
// empty value or null.
export function shownInPlaceOf(reference, marker, page) {
  const a = visibleBlocks(reference, { marks: false }), b = visibleBlocks(page, { marks: false });
  let start = 0, end = 0;
  while (start < Math.min(a.length, b.length) && a[start] === b[start]) start++;
  while (end < Math.min(a.length, b.length) - start && a.at(-1 - end) === b.at(-1 - end)) end++;
  const shown = b.slice(start, b.length - end).join('\n'), around = a.find(block => block.includes(marker));
  const found = [shown];
  if (around !== undefined) {
    const before = around.slice(0, around.indexOf(marker)), after = around.slice(around.indexOf(marker) + marker.length);
    if (shown.length >= before.length + after.length && shown.startsWith(before) && shown.endsWith(after)) found.push(shown.slice(before.length, shown.length - after.length));
  }
  return [...new Set(found)].filter(text => text && text.length <= 200);
}
