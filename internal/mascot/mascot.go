// Package mascot holds Domo, the dome-shelled turtle carrying a terminal,
// as pixel art shared by the consent card and the target view. It only
// returns pixels; each caller turns them into its own styled cells.
package mascot

import "strings"

// RGB is one 24-bit color.
type RGB [3]uint8

// Width is the art width in pixels (and in terminal cells once rendered).
const Width = 24

// Domo's art, two pixel rows per terminal row. '.' is transparent; 'w'/'e'
// are the eye, 'p' the prompt and 'u' its blinking cursor.
var (
	art = [...]string{
		"....kkkkkkkkkk..........",
		"..kkTTTTTTTTTTkk........",
		".kTtkkkkkkkkkkTTk.......",
		"kTTtkrdddddddktTTk......",
		"kTtTkdpddddddkTtTk.kkkk.",
		"kTTtkddpdddddktTTkkhgggk",
		"ktTTkdddpddddkTTtkkgwegk",
		"kTtTkddpdddddkTtTkkgcggk",
		"kTTtkdpdduuudktTTkkGggk.",
		"kTtTkkkkkkkkkkTtTkGgk...",
		"kTTtTTtTTtTTtTTtTkGk....",
		".kmmmmmmmmmmmmmmmkGk....",
		"..kGGGGGGGGGGGGGGGgk....",
		"...kggk......kggk.......",
		"...kggk......kggk.......",
		"...kkkk......kkkk.......",
	}
	stride = [...]string{
		"..kggk........kggk......",
		"..kggk........kggk......",
		"..kkkk........kkkk......",
	}
	// HeadCol is the first pixel column of the head, which pulls into the
	// shell on refusal.
	HeadCol = 18
	colors  = map[byte]RGB{
		'k': {20, 60, 44}, 'g': {134, 239, 172}, 'G': {74, 201, 128}, 'h': {209, 250, 229},
		'd': {12, 18, 20}, 'r': {40, 58, 62}, 'p': {134, 239, 172}, 'u': {134, 239, 172},
		'w': {248, 250, 249}, 'e': {12, 18, 20}, 'c': {252, 165, 165},
		'T': {34, 160, 107}, 't': {87, 217, 160}, 'm': {196, 228, 128},
	}
)

// Pose is one animation state.
type Pose struct {
	// Hidden pulls the head and legs into the shell and dims the screen.
	Hidden bool
	// Blink closes the eyes, CursorOff hides the prompt cursor and Step
	// moves the legs to the second stride.
	Blink, CursorOff, Step bool
}

// Pixels returns a fresh copy of the art in pose p.
func Pixels(p Pose) [][]byte {
	px := make([][]byte, len(art))
	for i, r := range art {
		px[i] = []byte(r)
	}
	legs := len(px) - len(stride)
	if p.Step && !p.Hidden {
		for i, r := range stride {
			px[legs+i] = []byte(r)
		}
	}
	for _, r := range px {
		for x, c := range r {
			switch {
			case (c == 'p' || c == 'u') && p.Hidden:
				r[x] = 'r'
			case c == 'u' && p.CursorOff:
				r[x] = 'd'
			case (c == 'w' || c == 'e') && p.Blink:
				r[x] = 'k'
			}
		}
	}
	if p.Hidden {
		for i := 0; i < legs; i++ {
			r := px[i]
			for x := HeadCol; x < len(r); x++ {
				r[x] = '.'
			}
			if c := r[HeadCol-1]; c != '.' && c != 'k' {
				r[HeadCol] = 'k'
			}
		}
		for x, c := range px[legs] {
			if c == 'g' {
				px[legs][x] = 'G'
			}
		}
		for i := legs + 1; i < len(px); i++ {
			px[i] = []byte(strings.Repeat(".", Width))
		}
	}
	return px
}

// Color is the color of a non-transparent pixel.
func Color(c byte) RGB { return colors[c] }

// Cell is one terminal cell of the half-block rendering: Glyph drawn in FG,
// over BG when HasBG. A blank cell has Glyph " " and no color.
type Cell struct {
	Glyph    string
	FG, BG   RGB
	HasColor bool
	HasBG    bool
}

// Cells renders two pixel rows per terminal row with the upper half block:
// the foreground is the top pixel and the background the bottom one.
func Cells(px [][]byte) [][]Cell {
	var out [][]Cell
	for y := 0; y < len(px); y += 2 {
		row := make([]Cell, 0, len(px[y]))
		for x := range px[y] {
			top, bot := px[y][x], byte('.')
			if y+1 < len(px) {
				bot = px[y+1][x]
			}
			switch {
			case top == '.' && bot == '.':
				row = append(row, Cell{Glyph: " "})
			case bot == '.':
				row = append(row, Cell{Glyph: "▀", FG: colors[top], HasColor: true})
			case top == '.':
				row = append(row, Cell{Glyph: "▄", FG: colors[bot], HasColor: true})
			case colors[top] == colors[bot]:
				row = append(row, Cell{Glyph: "█", FG: colors[top], HasColor: true})
			default:
				row = append(row, Cell{Glyph: "▀", FG: colors[top], BG: colors[bot], HasColor: true, HasBG: true})
			}
		}
		out = append(out, row)
	}
	return out
}

// Rows is the rendered height in terminal rows.
func Rows() int { return (len(art) + 1) / 2 }
