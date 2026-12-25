package quantum

// The lowest offset, less 1, of each position slot, and the number of extra
// bits that follow it. The lowest length, less 5, of each length slot of
// selector 6, and its extra bits.
var (
	positionBase  [42]uint32
	positionExtra [42]uint8
	lengthBase    [27]uint8
	lengthExtra   [27]uint8
)

func init() {
	for s := range positionBase {
		if s >= 4 {
			positionExtra[s] = uint8(s/2 - 1)
		}
		if s > 0 {
			positionBase[s] = positionBase[s-1] + 1<<positionExtra[s-1]
		}
	}
	for s := range lengthBase {
		if s >= 6 && s < 26 {
			lengthExtra[s] = uint8((s - 2) / 4)
		}
		if s > 0 {
			lengthBase[s] = lengthBase[s-1] + 1<<lengthExtra[s-1]
		}
	}
}

// The numbers of the update of a model.
const (
	modelStep    = 8    // what a symbol adds to its frequency
	modelMax     = 3800 // the most total frequency
	modelFirst   = 4    // the number of halvings before the first sort, with the sort
	modelReorder = 50   // the number of halvings from one sort to the next
)

// model holds the frequencies of the symbols that one part of the stream
// uses, the symbol with the highest frequency near the start.
type model struct {
	n   int // the number of symbols
	sym [64]uint8
	// cum[i] is the sum of the frequencies of the symbols from i to the
	// end, so cum[0] is the total, and cum[n] is 0.
	cum [65]uint16
	// reorder is the number of halvings until the next sort.
	reorder int
}

// reset gives the model n symbols, from first, each with a frequency of 1.
func (m *model) reset(first, n int) {
	m.n, m.reorder = n, modelFirst
	for i := range n {
		m.sym[i] = uint8(first + i)
		m.cum[i] = uint16(n - i)
	}
	m.cum[n] = 0
}

// update adds to the frequency of the symbol at i, and keeps the total at
// modelMax or below.
func (m *model) update(i int) {
	for j := range i + 1 {
		m.cum[j] += modelStep
	}
	if m.cum[0] <= modelMax {
		return
	}
	if m.reorder--; m.reorder > 0 {
		for j := m.n - 1; j >= 0; j-- {
			m.cum[j] = max(m.cum[j]/2, m.cum[j+1]+1)
		}
		return
	}
	m.reorder = modelReorder
	var freq [64]uint16
	for j := range m.n {
		freq[j] = (m.cum[j] - m.cum[j+1] + 1) / 2
	}
	// The order of symbols with the same frequency is a part of the format,
	// so this must be this sort, which swaps at each larger frequency.
	for j := range m.n - 1 {
		for k := j + 1; k < m.n; k++ {
			if freq[j] < freq[k] {
				freq[j], freq[k] = freq[k], freq[j]
				m.sym[j], m.sym[k] = m.sym[k], m.sym[j]
			}
		}
	}
	for j := m.n - 1; j >= 0; j-- {
		m.cum[j] = m.cum[j+1] + freq[j]
	}
}

// models holds the models of a stream.
type models struct {
	selector model
	literal  [4]model
	position [3]model // for the selectors 4, 5 and 6
	length   model    // for the selector 6
}

// reset starts the models for a window of 2^window bytes.
func (m *models) reset(window int) {
	m.selector.reset(0, 7)
	for i := range m.literal {
		m.literal[i].reset(64*i, 64)
	}
	slots := 2 * window
	m.position[0].reset(0, min(slots, 24))
	m.position[1].reset(0, min(slots, 36))
	m.position[2].reset(0, slots)
	m.length.reset(0, len(lengthBase))
}
