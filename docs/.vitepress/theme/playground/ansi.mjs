// A small ANSI renderer for the playground: it turns one terminal row (text
// plus escape sequences) into HTML cells. SGR attributes are applied
// (reset, bold, dim, underline, reverse, basic/256/truecolor foreground and
// background); every other CSI, OSC or ESC sequence and C0 control is
// dropped, so a row can never move a cursor or change the page. Text is
// HTML-escaped. Each character occupies exactly one or two cells: block
// elements and box-drawing lines are drawn with CSS so glyph metrics and
// font fallback cannot misalign the grid.

export const TERMINAL_FG = [224, 233, 230]
export const TERMINAL_BG = [17, 23, 24]

const BASIC = [
  [0, 0, 0], [205, 49, 49], [13, 188, 121], [229, 229, 16],
  [36, 114, 200], [188, 63, 188], [17, 168, 205], [229, 229, 229],
  [102, 102, 102], [241, 76, 76], [35, 209, 139], [245, 245, 67],
  [59, 142, 234], [214, 112, 214], [41, 184, 219], [255, 255, 255]
]

function xterm256(n) {
  if (n < 16) return BASIC[n]
  if (n >= 232) {
    const v = 8 + (n - 232) * 10
    return [v, v, v]
  }
  const i = n - 16
  const level = (x) => (x === 0 ? 0 : 55 + x * 40)
  return [level(Math.floor(i / 36)), level(Math.floor(i / 6) % 6), level(i % 6)]
}

function freshStyle() {
  return { fg: null, bg: null, bold: false, dim: false, underline: false, reverse: false }
}

// applySgr updates style in place from the numeric parameters of one SGR.
export function applySgr(style, params) {
  const p = params.length ? params : [0]
  for (let i = 0; i < p.length; i++) {
    const n = p[i]
    if (n === 0) Object.assign(style, freshStyle())
    else if (n === 1) style.bold = true
    else if (n === 2) style.dim = true
    else if (n === 4) style.underline = true
    else if (n === 7) style.reverse = true
    else if (n === 22) style.bold = style.dim = false
    else if (n === 24) style.underline = false
    else if (n === 27) style.reverse = false
    else if (n >= 30 && n <= 37) style.fg = BASIC[n - 30]
    else if (n >= 90 && n <= 97) style.fg = BASIC[n - 82]
    else if (n === 39) style.fg = null
    else if (n >= 40 && n <= 47) style.bg = BASIC[n - 40]
    else if (n >= 100 && n <= 107) style.bg = BASIC[n - 92]
    else if (n === 49) style.bg = null
    else if (n === 38 || n === 48) {
      let color = null
      if (p[i + 1] === 2 && i + 4 < p.length) {
        color = [p[i + 2], p[i + 3], p[i + 4]].map((v) => Math.max(0, Math.min(255, v)))
        i += 4
      } else if (p[i + 1] === 5 && i + 2 < p.length) {
        color = xterm256(Math.max(0, Math.min(255, p[i + 2])))
        i += 2
      } else {
        break // malformed extended color: ignore the rest
      }
      if (n === 38) style.fg = color
      else style.bg = color
    }
  }
}

const rgb = (c) => `rgb(${c[0]},${c[1]},${c[2]})`

function colors(style) {
  let fg = style.fg || TERMINAL_FG
  let bg = style.bg
  if (style.reverse) {
    const back = bg || TERMINAL_BG
    bg = fg
    fg = back
  }
  if (style.dim) {
    const base = bg || TERMINAL_BG
    fg = fg.map((v, i) => Math.round((v + base[i]) / 2))
  }
  return { fg, bg }
}

const escapeHTML = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c])

// wide reports East Asian wide and fullwidth code points (two cells).
export function wide(cp) {
  return (cp >= 0x1100 && cp <= 0x115f) || (cp >= 0x2e80 && cp <= 0x303e) || (cp >= 0x3041 && cp <= 0x33ff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) || (cp >= 0x4e00 && cp <= 0x9fff) || (cp >= 0xa000 && cp <= 0xa4cf) ||
    (cp >= 0xac00 && cp <= 0xd7a3) || (cp >= 0xf900 && cp <= 0xfaff) || (cp >= 0xfe30 && cp <= 0xfe4f) ||
    (cp >= 0xff00 && cp <= 0xff60) || (cp >= 0xffe0 && cp <= 0xffe6) || (cp >= 0x1f300 && cp <= 0x1f64f) ||
    (cp >= 0x1f900 && cp <= 0x1f9ff) || (cp >= 0x20000 && cp <= 0x3fffd)
}

// blockCoverage describes the filled part of a block element as the side it
// grows from and its fraction of the cell.
function blockCoverage(cp) {
  if (cp === 0x2580) return ['bottom', 0.5]
  if (cp >= 0x2581 && cp <= 0x2588) return ['top', (cp - 0x2580) / 8]
  if (cp >= 0x2589 && cp <= 0x258f) return ['right', (0x2590 - cp) / 8]
  if (cp === 0x2590) return ['left', 0.5]
  if (cp === 0x2594) return ['bottom', 1 / 8]
  if (cp === 0x2595) return ['left', 1 / 8]
  return null
}

// Box-drawing glyphs drawn by CSS classes in the playground stylesheet.
const BOX = { 0x2500: 'h', 0x2502: 'v', 0x251c: 'vr', 0x2524: 'vl', 0x256d: 'dr', 0x256e: 'dl', 0x256f: 'ul', 0x2570: 'ur' }

function cellsHTML(text, fg) {
  let out = ''
  let ascii = ''
  const flush = () => {
    if (ascii) out += escapeHTML(ascii)
    ascii = ''
  }
  const chars = Array.from(text)
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]
    const cp = ch.codePointAt(0)
    if (cp >= 0x20 && cp < 0x7f) {
      ascii += ch
      continue
    }
    flush()
    if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) continue
    const block = blockCoverage(cp)
    if (block) {
      const pct = (block[1] * 100).toFixed(2)
      out += `<span class="c" style="background:linear-gradient(to ${block[0]},${rgb(fg)} ${pct}%,transparent ${pct}%)"></span>`
      continue
    }
    const box = BOX[cp]
    if (box === 'h') {
      let n = 1
      while (chars[i + n] === ch) n++
      i += n - 1
      out += `<span class="c bx h" style="width:${n}ch"></span>`
      continue
    }
    if (box) {
      out += `<span class="c bx ${box}"></span>`
      continue
    }
    out += `<span class="c${wide(cp) ? ' w' : ''}">${escapeHTML(ch)}</span>`
  }
  flush()
  return out
}

// ansiToHTML renders one row. Each styled run becomes a span carrying its
// colors; the terminal background shows through unstyled runs.
export function ansiToHTML(row) {
  const style = freshStyle()
  let html = ''
  let text = ''
  const emit = () => {
    if (!text) return
    const { fg, bg } = colors(style)
    const css = [`color:${rgb(fg)}`]
    if (bg) css.push(`background:${rgb(bg)}`)
    if (style.bold) css.push('font-weight:700')
    if (style.underline) css.push('text-decoration:underline')
    html += `<span class="r" style="${css.join(';')}">${cellsHTML(text, fg)}</span>`
    text = ''
  }
  for (let i = 0; i < row.length; i++) {
    const c = row.charCodeAt(i)
    if (c !== 0x1b) {
      text += row[i]
      continue
    }
    const next = row[i + 1]
    if (next === '[') {
      let j = i + 2
      while (j < row.length && row.charCodeAt(j) >= 0x30 && row.charCodeAt(j) <= 0x3f) j++
      const params = row.slice(i + 2, j)
      while (j < row.length && row.charCodeAt(j) >= 0x20 && row.charCodeAt(j) <= 0x2f) j++
      const final = row[j]
      if (final === 'm' && /^[0-9;]*$/.test(params)) {
        emit()
        applySgr(style, params === '' ? [] : params.split(';').map((v) => (v === '' ? 0 : Number(v))))
      }
      i = j // other CSI sequences (cursor moves, DEC 2026, erase) are dropped
    } else if (next === ']' || next === 'P' || next === '_' || next === '^' || next === 'X') {
      // OSC, DCS, APC, PM, SOS: skip to BEL or ST.
      let j = i + 2
      while (j < row.length && row.charCodeAt(j) !== 0x07 && !(row.charCodeAt(j) === 0x1b && row[j + 1] === '\\')) j++
      i = row.charCodeAt(j) === 0x07 ? j : j + 1
    } else {
      i += 1
    }
  }
  emit()
  return html
}

// plainText strips every escape sequence, for the accessible text copy.
export function plainText(row) {
  return row.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').replace(/\x1b[\]P_^X][^\x07\x1b]*(\x07|\x1b\\)?/g, '').replace(/[\x00-\x1f\x7f]/g, '')
}
