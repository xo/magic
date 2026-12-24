// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar13/encoder.rs and rar13.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: a member is always coded a window at a time.

package pack

import (
	"bytes"
	"io"
	"sync"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// history13 is the history that a window keeps behind the position. The
	// window of the format is 64 KiB, and no token reaches back past 32 KiB.
	history13 = 0x10000
	// lookahead13 is how far past the start of a flags group its planning can
	// read: nine tokens of at most 258 bytes, and then a lazy look.
	lookahead13 = 4096
	// chunk13 is how many bytes of a member one window reads.
	chunk13 = 1 << 20

	hashBits13         = 16
	maxCandidates13    = 64
	shortSample13      = 4096
	distantShort13     = 16 << 10
	stModeMinLiterals  = 16
	maxLongDistance13  = 0x7fff
	noDistance13       = ^uint32(0)
	maxMatch13         = 258
	starting13MaxDist3 = 0x2001
)

// finder13 is a chain of the last 64 Ki positions for each hash of three
// bytes. Positions go in just before a query needs them. They are positions
// in the member plus one, so 0 ends a chain, and a member of the format has
// less than 4 GiB.
type finder13 struct {
	head [1 << hashBits13]uint32
	prev [history13]uint32
	// base is the position in the member of the first byte of the window.
	base uint32
	// inserted is the first position that is not in the chains.
	inserted uint32
}

func hash13(data []byte, pos int) uint32 {
	d := data[pos : pos+3 : pos+3]
	v := uint32(d[0]) | uint32(d[1])<<8 | uint32(d[2])<<16
	return v * 0x9e3779b1 >> (32 - hashBits13)
}

// insertBefore puts every position of the window before pos in the chains.
func (f *finder13) insertBefore(data []byte, pos int) {
	end := f.base + uint32(pos)
	for ; f.inserted < end; f.inserted++ {
		h := hash13(data, int(f.inserted-f.base))
		f.prev[f.inserted&(history13-1)] = f.head[h]
		f.head[h] = f.inserted + 1
	}
}

// slide moves the start of the window to the position base of the member.
func (f *finder13) slide(data []byte, pos int, base uint32) {
	f.insertBefore(data, pos)
	f.base = base
}

// first returns the head of the chain of pos, for next.
func (f *finder13) first(data []byte, pos int) uint32 {
	f.insertBefore(data, pos)
	return f.head[hash13(data, pos)]
}

// next returns the first candidate of a chain that is before pos, as a
// position in the window, and the rest of the chain. It returns -1 at the
// end.
func (f *finder13) next(link uint32, pos int) (int, uint32) {
	for {
		if link == 0 || link-1 < f.base {
			return -1, 0
		}
		at := link - 1
		// Links only go to older positions. A slot that a newer position took
		// points forward, and ends the chain.
		older := f.prev[at&(history13-1)]
		if older >= link {
			older = 0
		}
		link = older
		if c := int(at - f.base); c < pos {
			return c, link
		}
	}
}

// options13 is what a level asks of the encoder.
type options13 struct {
	lazy        bool
	stModeRuns  bool
	maxDistance int
	priced      bool
}

// optionsForLevel13 is EncodeOptions::for_level. A level below 0 is the
// default, 5.
func optionsForLevel13(level int) options13 {
	if level < 0 || level > 5 {
		level = 5
	}
	o := options13{
		lazy:        level == 5,
		priced:      level == 5,
		stModeRuns:  level >= 3,
		maxDistance: maxLongDistance13,
	}
	if level < 5 {
		o.maxDistance = [...]int{0, 4 << 10, 8 << 10, 16 << 10, 24 << 10}[level]
	}
	return o
}

// kind13 is the kind of a token.
type kind13 uint8

const (
	literal13 kind13 = iota
	short13
	repeat13
	old13
	long13
)

// token13 is a literal or a match. A literal holds its byte in distance.
type token13 struct {
	kind kind13
	// code is the short code of an old distance, 10 to 13.
	code     uint8
	length   uint16
	distance uint32
}

// flag13 is the one or two flag bits of a token.
type flag13 struct {
	bits, n uint8
}

// flagFor returns the flag of a literal or of a long match, which is one bit
// if its kind is the likely one.
func flagFor(likely bool) flag13 {
	if likely {
		return flag13{1, 1}
	}
	return flag13{1, 2}
}

// put writes the flag at bit start of a flags byte.
func (f flag13) put(flags *uint8, start uint8) {
	*flags |= f.bits << (8 - start - f.n)
}

// state13 is the adaptive state that the encoder shares with the decoder. The
// names of its fields are those of the decoder.
type state13 struct {
	chSet, chSetC, chSetB [256]uint16
	chSetA                [256]uint8
	// at, atC, atB and atA are the places of each value in those sets.
	at, atC, atB, atA      [256]uint8
	nToPl, nToPlB, nToPlC  [256]uint8
	avrPlc, avrPlcB        uint32
	avrLn1, avrLn2, avrLn3 uint32
	maxDist3               uint32
	nhfb, nlzb, numHuf     uint32
	oldDist                [4]uint32
	oldDistPtr             uint32
	lastDist, lastLength   uint32
	lCount                 uint32
}

// encoder13 codes the members of RAR 1.3, 1.4 and 1.5. Its state goes from a
// member to the next one of a solid archive.
type encoder13 struct {
	state13
	bits  match.BitWriter
	opts  options13
	books *books13
}

func newEncoder13(opts options13) *encoder13 {
	e := &encoder13{opts: opts, books: allBooks13()}
	e.avrPlc = 0x3500
	e.maxDist3 = starting13MaxDist3
	e.nhfb, e.nlzb = 0x80, 0x80
	for i := range e.oldDist {
		e.oldDist[i] = noDistance13
	}
	e.lastDist = noDistance13
	for i := range 256 {
		e.chSet[i] = uint16(i) << 8
		e.chSetC[i] = uint16(uint8(-i)) << 8
		e.chSetB[i] = uint16(i) << 8
		e.chSetA[i] = uint8(i)
		e.at[i], e.atB[i], e.atA[i] = uint8(i), uint8(i), uint8(i)
		e.atC[uint8(-i)] = uint8(i)
	}
	corrHuff(&e.chSetB, &e.nToPlB)
	return e
}

// member13 is how far the coding of a member is.
type member13 struct {
	finder finder13
	// pos is the position in the member that is coded up to.
	pos int64
	// literalRuns tells that short matches are rare, so that a triplet far
	// back does not pay for the end of a literal run.
	literalRuns bool
	straddles   bool
	straddle    straddle13
	// stModeOpen tells that a literal run reached the end of the window.
	stModeOpen bool
	plan       plan13
	payloads   []token13
	planner    *encoder13
}

// straddle13 is a token whose flag did not fit in the rest of a flags byte.
// The decoder reads the next flags byte in the middle of a flag, so that the
// first bit of the flag closes a byte and the second one opens the next.
type straddle13 struct {
	token token13
	rest  flag13
}

// splitFlag puts what fits of a flag of two bits in the last bit of flags.
func splitFlag(flags *uint8, start uint8, f flag13, t token13) straddle13 {
	fits := 8 - start
	flag13{f.bits >> (f.n - fits), fits}.put(flags, start)
	rest := f.n - fits
	return straddle13{token: t, rest: flag13{f.bits & (1<<rest - 1), rest}}
}

// encode codes a member of size bytes and gives the packed bytes to out a
// window at a time. It stops without an error if out returns false. chunk is
// how much of the member a window reads.
func (e *encoder13) encode(r io.Reader, size int64, chunk int, out packedFunc) (bool, error) {
	if size == 0 {
		return true, nil
	}
	// The decoder drops the literal run of short matches at the start of
	// every member, solid or not.
	e.bits = match.BitWriter{}
	e.lCount = 0
	m := &member13{planner: newEncoder13(e.opts)}
	var window []byte
	var read int64
	for {
		want := int(min(size-read, int64(chunk)))
		have := len(window)
		window = grow(window, want)
		if _, err := io.ReadFull(r, window[have:]); err != nil {
			return false, sourceError(err)
		}
		read += int64(want)
		e.window(m, window, size)
		if whole := e.bits.TakeBytes(); len(whole) != 0 {
			if goesOn, err := out(whole, m.pos); err != nil || !goesOn {
				return false, err
			}
		}
		if read == size {
			break
		}
		base := int64(m.finder.base)
		keep := max(m.pos-history13, base)
		m.finder.slide(window, int(m.pos-base), uint32(keep))
		window = window[:copy(window, window[keep-base:])]
	}
	if tail := e.bits.Finish(); len(tail) != 0 {
		if goesOn, err := out(tail, size); err != nil || !goesOn {
			return false, err
		}
	}
	e.bits = match.BitWriter{}
	return true, nil
}

// window codes the member from its position on. A window that does not reach
// the end of the member is coded up to the first flags group that starts
// near its end, so that every choice sees the same as with the whole member.
func (e *encoder13) window(m *member13, data []byte, size int64) {
	base := int64(m.finder.base)
	last := base+int64(len(data)) == size
	if m.pos == 0 && size > distantShort13 && e.opts.maxDistance > distantShort13 &&
		e.opts.stModeRuns && !e.opts.lazy && !e.opts.priced {
		m.literalRuns = shortMatchesAreSparse(data)
	}
	limit := len(data)
	if !last {
		limit = max(len(data)-lookahead13, 0)
	}
	pos := int(m.pos - base)
	defer func() { m.pos = base + int64(pos) }()
	if m.stModeOpen {
		if !e.stModeRun(m, data, &pos, limit) {
			return
		}
		m.stModeOpen = false
		e.stModeExit()
	}
	// Each flags group is planned on a copy of the state, and coded after
	// its flags byte is known.
	p := m.planner
	for {
		if last {
			if pos >= len(data) && !m.straddles {
				return
			}
		} else if pos >= limit {
			return
		}
		var flags, used uint8
		payloads := m.payloads[:0]
		p.state13 = e.state13
		p.bits.Reset()
		enters := false
		if m.straddles {
			m.straddles = false
			m.straddle.rest.put(&flags, 0)
			used = m.straddle.rest.n
			payloads = append(payloads, m.straddle.token)
			p.emit(m.straddle.token)
		}
		for used < 8 && pos < len(data) {
			var t token13
			var ok bool
			if e.opts.priced {
				t, ok = p.plannedStep(m, data, pos, base+int64(pos))
			} else {
				t, ok = p.chooseToken(m, data, pos)
			}
			if ok {
				f := flag13{0, 2}
				if t.kind == long13 {
					f = flagFor(p.nlzb > p.nhfb)
				}
				next := pos + int(t.length)
				if used+f.n <= 8 {
					f.put(&flags, used)
					used += f.n
					pos = next
					p.emit(t)
					payloads = append(payloads, t)
					m.plan.consume()
					continue
				}
				if e.opts.priced {
					// The plan counted on this match, so its flag goes across
					// the byte.
					m.straddle, m.straddles = splitFlag(&flags, used, f, t), true
					used = 8
					pos = next
					m.plan.consume()
					break
				}
			}
			f := flagFor(p.nlzb <= p.nhfb)
			t = token13{kind: literal13, length: 1, distance: uint32(data[pos])}
			m.plan.consume()
			if used+f.n > 8 {
				m.straddle, m.straddles = splitFlag(&flags, used, f, t), true
				pos++
				break
			}
			f.put(&flags, used)
			payloads = append(payloads, t)
			used += f.n
			if used == 8 && p.numHuf >= stModeMinLiterals && pos+1 < len(data) {
				enters = true
			}
			pos++
			p.emitLiteral(byte(t.distance))
		}
		m.payloads = payloads
		e.emitFlags(flags)
		for _, t := range payloads {
			e.emit(t)
		}
		if enters {
			if e.opts.stModeRuns && !e.stModeRun(m, data, &pos, limit) {
				m.stModeOpen = true
				return
			}
			e.stModeExit()
		}
	}
}

// chooseToken returns the match at pos of the greedy and lazy parses.
func (e *encoder13) chooseToken(m *member13, data []byte, pos int) (token13, bool) {
	var found [4]token13
	n := e.findTokens(&m.finder, data, pos, false, &found)
	best, bestScore := -1, 0
	for i := range n {
		cost := e.tokenCost(found[i])
		if cost < 0 {
			continue
		}
		score := cost * 256 / int(found[i].length)
		if best < 0 || score < bestScore ||
			score == bestScore && found[i].length > found[best].length {
			best, bestScore = i, score
		}
	}
	if best < 0 {
		return token13{}, false
	}
	t := found[best]
	// A lone triplet can keep a run from its stmode for three bytes.
	if m.literalRuns && e.numHuf >= stModeMinLiterals && isDistantTriplet(t) {
		return token13{}, false
	}
	if e.opts.lazy && e.lazyLiteral(m, data, pos, t) {
		return token13{}, false
	}
	return t, true
}

func isDistantTriplet(t token13) bool {
	return t.kind == long13 && t.length == 3 && t.distance > distantShort13
}

// lazyLiteral tells whether a match one byte on is better than cur by two
// bytes.
func (e *encoder13) lazyLiteral(m *member13, data []byte, pos int, cur token13) bool {
	if cur.kind != short13 && cur.kind != long13 {
		return false
	}
	saved := e.state13
	e.lastDist, e.lastLength = noDistance13, 0
	for i := range e.oldDist {
		e.oldDist[i] = noDistance13
	}
	var found [4]token13
	n := e.findTokens(&m.finder, data, pos+1, true, &found)
	e.state13 = saved
	return n != 0 && found[0].length >= cur.length+2
}

// findTokens lists the matches at pos, the cheapest kind first. With first
// it stops at the first one.
func (e *encoder13) findTokens(f *finder13, data []byte, pos int, first bool, found *[4]token13) int {
	n := 0
	if t, ok := e.findRepeat(data, pos); ok {
		found[n] = t
		n++
		if first {
			return n
		}
	}
	if t, ok := e.findOld(data, pos); ok {
		found[n] = t
		n++
		if first {
			return n
		}
	}
	if t, ok := findShort(data, pos); ok {
		found[n] = t
		n++
		if first {
			return n
		}
	}
	if t, ok := findLong(data, pos, e.opts.maxDistance, f); ok {
		if longLengthCode(int(t.length), t.distance, e.maxDist3) >= 0 {
			found[n] = t
			n++
		}
	}
	return n
}

func (e *encoder13) findRepeat(data []byte, pos int) (token13, bool) {
	if e.lastDist == noDistance13 {
		return token13{}, false
	}
	distance, length := int(e.lastDist), int(e.lastLength)
	if distance > pos || pos+length > len(data) || match.Length(data, pos, distance, length) != length {
		return token13{}, false
	}
	return token13{kind: repeat13, length: uint16(length), distance: e.lastDist}, true
}

func (e *encoder13) findOld(data []byte, pos int) (token13, bool) {
	var best token13
	for code := uint32(10); code <= 13; code++ {
		distance := e.oldDist[(e.oldDistPtr-(code-9))&3]
		if distance == noDistance13 || int(distance) > pos {
			continue
		}
		length := match.Length(data, pos, int(distance), maxMatch13)
		if length >= 3 && oldIsEncodable(length, distance) && length > int(best.length) {
			best = token13{kind: old13, code: uint8(code), length: uint16(length), distance: distance}
		}
	}
	return best, best.length >= 3
}

func findShort(data []byte, pos int) (token13, bool) {
	limit := min(len(data)-pos, 10)
	if limit < 2 {
		return token13{}, false
	}
	first := data[pos]
	from := max(pos-256, 0)
	best := token13{kind: short13}
	// The nearest is first, so that equal lengths keep the smaller distance.
	for end := pos; ; {
		i := bytes.LastIndexByte(data[from:end], first)
		if i < 0 {
			break
		}
		end = from + i
		distance := pos - end
		length := 1
		for length < limit && data[pos+length] == data[pos+length-distance] {
			length++
		}
		if length >= 2 && length > int(best.length) {
			best.distance, best.length = uint32(distance), uint16(length)
			if length == limit {
				break
			}
		}
	}
	return best, best.length >= 2
}

func findLong(data []byte, pos, maxDistance int, f *finder13) (token13, bool) {
	if pos == 0 || pos+2 >= len(data) {
		return token13{}, false
	}
	maxDistance = min(pos, maxLongDistance13, maxDistance)
	if maxDistance == 0 {
		return token13{}, false
	}
	maxLength := min(len(data)-pos, maxMatch13)
	best, bestDistance, checked := 0, 0, 0
	at, link := f.next(f.first(data, pos), pos)
	for ; at >= 0; at, link = f.next(link, pos) {
		distance := pos - at
		if distance > maxDistance {
			break
		}
		// The near candidates are few and do not count.
		if distance > 256 {
			if checked >= maxCandidates13 {
				break
			}
			checked++
		}
		if best == 0 || data[at+best] == data[pos+best] {
			length := match.Length(data, pos, distance, maxLength)
			if length > best && length >= minLong13(distance) {
				best, bestDistance = length, distance
				if length == maxLength {
					break
				}
			}
		}
	}
	return token13{kind: long13, length: uint16(best), distance: uint32(bestDistance)}, best >= 3
}

// minLong13 is the shortest long match at a distance. The format adds eight
// to the lengths of the near ones.
func minLong13(distance int) int {
	if distance <= 256 {
		return 11
	}
	return 3
}

func oldIsEncodable(length int, distance uint32) bool {
	return oldLengthCode(length, distance, 0x2001) >= 0 && oldLengthCode(length, distance, 0x7f00) >= 0
}

// oldLengthCode returns the length code of a match at an old distance, or -1.
func oldLengthCode(length int, distance, maxDist3 uint32) int {
	if distance > 256 {
		length--
	}
	if distance >= maxDist3 {
		length--
	}
	length -= 2
	// DOS RAR 1.402 does not read the code of all ones reliably.
	if length < 0 || length == 0xff {
		return -1
	}
	return length
}

// longLengthCode returns the length code of a long match, or -1.
func longLengthCode(length int, distance, maxDist3 uint32) int {
	if distance >= maxDist3 {
		length--
	}
	if distance <= 256 {
		length -= 8
	}
	if length < 3 {
		return -1
	}
	return length - 3
}

// shortMatchesAreSparse samples how often a pair of bytes comes again within
// the reach of a short match. The sample is long enough, because its member
// has more than 16 KiB.
func shortMatchesAreSparse(data []byte) bool {
	data = data[:shortSample13]
	var previous [shortSample13]uint16
	for i := range previous {
		previous[i] = 0xffff
	}
	hits := 0
	for pos := range len(data) - 1 {
		h := (uint16(data[pos]) | uint16(data[pos+1])<<8) * 0x9e37 >> 4
		at := int(previous[h])
		previous[h] = uint16(pos)
		if at < pos && pos-at <= 256 && data[at] == data[pos] && data[at+1] == data[pos+1] {
			hits++
			if hits >= shortSample13/64 {
				return false
			}
		}
	}
	return true
}

// tokenCost is what a match costs in bits, or -1 if it has no code.
func (e *encoder13) tokenCost(t token13) int {
	breaks := 0
	if e.lCount == 2 {
		breaks = 1
	}
	switch t.kind {
	case repeat13:
		if e.lCount == 2 {
			return 2 + 1
		}
		return 2 + e.shortPrefixCost(9)
	case short13:
		return 2 + breaks + e.shortPrefixCost(int(t.length)-2) + e.books.hf2.cost(int(e.atA[t.distance-1]))
	case old13:
		code := oldLengthCode(int(t.length), t.distance, e.maxDist3)
		if e.books.l1[code].n == 0 {
			return -1
		}
		return 2 + breaks + e.shortPrefixCost(int(t.code)) + e.books.l1.cost(code)
	default:
		flag := int(flagFor(e.nlzb > e.nhfb).n)
		code := longLengthCode(int(t.length), t.distance, e.maxDist3)
		return flag + e.longLengthCost(code) + e.distanceBook().cost(int(e.distancePlace(t.distance))) + 7
	}
}

func (e *encoder13) emit(t token13) {
	switch t.kind {
	case literal13:
		e.emitLiteral(byte(t.distance))
	case short13:
		e.emitShort(t)
	case repeat13:
		e.emitRepeat()
	case old13:
		e.emitOld(t)
	case long13:
		e.emitLong(t)
	}
}

func (e *encoder13) emitFlags(flags uint8) {
	place := e.atC[flags]
	e.put(&e.books.hf2, int(place))
	var cur uint16
	var next uint8
	for {
		cur = e.chSetC[place]
		next = e.nToPlC[cur&0xff]
		e.nToPlC[cur&0xff]++
		cur++
		if cur&0xff != 0 {
			break
		}
		corrHuff(&e.chSetC, &e.nToPlC)
	}
	swap13(&e.chSetC, &e.atC, place, next, cur)
}

// swap13 moves the entry at place to next, with its new value.
func swap13(set *[256]uint16, at *[256]uint8, place, next uint8, value uint16) {
	other := set[next]
	set[place] = other
	at[other>>8] = place
	set[next] = value
	at[value>>8] = next
}

func (e *encoder13) emitLiteral(b byte) {
	place := e.at[b]
	e.emitPlace(int(place), place)
	e.numHuf++
}

func (e *encoder13) emitStModeLiteral(b byte) {
	place := e.at[b]
	e.emitPlace(int(place)+1, place)
}

func (e *encoder13) emitPlace(coded int, place uint8) {
	e.put(e.literalBook(), coded)
	e.avrPlc += uint32(place)
	e.avrPlc -= e.avrPlc >> 8
	e.nhfb += 16
	if e.nhfb > 0xff {
		e.nhfb = 0x90
		e.nlzb >>= 1
	}
	var cur uint16
	var next uint8
	for {
		cur = e.chSet[place]
		next = e.nToPl[cur&0xff]
		e.nToPl[cur&0xff]++
		cur++
		if cur&0xff <= 0xa1 {
			break
		}
		corrHuff(&e.chSet, &e.nToPl)
	}
	swap13(&e.chSet, &e.at, place, next, cur)
}

// stModeRun codes literals in stmode until a match is due or the member ends,
// and tells whether the run is over. A run that reaches limit first stays
// open for the next window.
func (e *encoder13) stModeRun(m *member13, data []byte, pos *int, limit int) bool {
	for *pos+1 < len(data) {
		if *pos >= limit {
			return false
		}
		if e.opts.priced {
			if e.plannedStModeStep(m, data, pos) {
				break
			}
			continue
		}
		var found [4]token13
		if e.findTokens(&m.finder, data, *pos, true, &found) != 0 &&
			(!m.literalRuns || !isDistantTriplet(found[0])) {
			break
		}
		e.emitStModeLiteral(data[*pos])
		*pos++
	}
	return true
}

// stModeExit codes the end of a literal run.
//
// This copies a bug of rars on purpose. At level 5, the last token of a run
// can be a stmode match that ends the member. The decoder has every byte of
// the member then, and does not read this exit. It keeps its count of
// literals, but the encoder clears its own. In a solid archive, the next
// member can come out wrong for that reason.
func (e *encoder13) stModeExit() {
	e.put(e.literalBook(), 0)
	e.bits.Write(1, 1)
	e.numHuf = 0
}

func (e *encoder13) emitShort(t token13) {
	e.numHuf = 0
	if e.lCount == 2 {
		e.bits.Write(0, 1)
	}
	e.emitShortCode(int(t.length) - 2)
	e.lCount = 0
	e.avrLn1 += uint32(t.length) - 2
	e.avrLn1 -= e.avrLn1 >> 4
	value := uint8(t.distance - 1)
	place := e.atA[value]
	e.put(&e.books.hf2, int(place))
	if place > 0 {
		other := e.chSetA[place-1]
		e.chSetA[place], e.atA[other] = other, place
		e.chSetA[place-1], e.atA[value] = value, place-1
	}
	e.remember(t)
}

func (e *encoder13) emitRepeat() {
	e.numHuf = 0
	if e.lCount == 2 {
		e.bits.Write(1, 1)
		return
	}
	e.emitShortCode(9)
	e.lCount++
}

func (e *encoder13) emitOld(t token13) {
	e.numHuf = 0
	if e.lCount == 2 {
		e.bits.Write(0, 1)
	}
	e.emitShortCode(int(t.code))
	e.lCount = 0
	e.put(&e.books.l1, oldLengthCode(int(t.length), t.distance, e.maxDist3))
	e.remember(t)
}

func (e *encoder13) emitShortCode(code int) {
	n := e.shortPrefixCost(code)
	x := shortXor2[code]
	if e.avrLn1 < 37 {
		x = shortXor1[code]
	}
	e.bits.Write(uint64(x>>(8-n)), uint(n))
}

func (e *encoder13) shortPrefixCost(code int) int {
	if e.avrLn1 < 37 {
		return int(shortLen1[code])
	}
	return int(shortLen2[code])
}

func (e *encoder13) emitLong(t token13) {
	e.numHuf = 0
	e.nlzb += 16
	if e.nlzb > 0xff {
		e.nlzb = 0x90
		e.nhfb >>= 1
	}
	old2 := e.avrLn2
	code := longLengthCode(int(t.length), t.distance, e.maxDist3)
	switch {
	case e.avrLn2 >= 122:
		e.put(&e.books.l2, code)
	case e.avrLn2 >= 64:
		e.put(&e.books.l1, code)
	case code <= 7:
		e.bits.Write(1, uint(code)+1)
	default:
		e.bits.Write(uint64(code), 16)
	}
	e.avrLn2 += uint32(code)
	e.avrLn2 -= e.avrLn2 >> 5

	place := e.distancePlace(t.distance)
	e.put(e.distanceBook(), int(place))
	e.avrPlcB += uint32(place)
	e.avrPlcB -= e.avrPlcB >> 8
	var cur uint16
	var next uint8
	for {
		cur = e.chSetB[place]
		next = e.nToPlB[cur&0xff]
		e.nToPlB[cur&0xff]++
		cur++
		if cur&0xff != 0 {
			break
		}
		corrHuff(&e.chSetB, &e.nToPlB)
	}
	swap13(&e.chSetB, &e.atB, place, next, cur)
	e.bits.Write(uint64(t.distance&0x7f), 7)

	old3 := e.avrLn3
	if code != 1 && code != 4 {
		if code == 0 && t.distance <= e.maxDist3 {
			e.avrLn3++
			e.avrLn3 -= e.avrLn3 >> 8
		} else if e.avrLn3 > 0 {
			e.avrLn3--
		}
	}
	if old3 > 0xb0 || e.avrPlc >= 0x2a00 && old2 < 0x40 {
		e.maxDist3 = 0x7f00
	} else {
		e.maxDist3 = starting13MaxDist3
	}
	e.remember(t)
}

func (e *encoder13) distancePlace(distance uint32) uint8 {
	return e.atB[uint8(distance>>7)]
}

func (e *encoder13) longLengthCost(code int) int {
	switch {
	case e.avrLn2 >= 122:
		return e.books.l2.cost(code)
	case e.avrLn2 >= 64:
		return e.books.l1.cost(code)
	case code <= 7:
		return code + 1
	}
	return 16
}

func (e *encoder13) distanceBook() *book13 {
	switch {
	case e.avrPlcB > 0x28ff:
		return &e.books.hf2
	case e.avrPlcB > 0x06ff:
		return &e.books.hf1
	}
	return &e.books.hf0
}

func (e *encoder13) literalBook() *book13 {
	switch {
	case e.avrPlc > 0x75ff:
		return &e.books.hf4
	case e.avrPlc > 0x5dff:
		return &e.books.hf3
	case e.avrPlc > 0x35ff:
		return &e.books.hf2
	case e.avrPlc > 0x0dff:
		return &e.books.hf1
	}
	return &e.books.hf0
}

func (e *encoder13) remember(t token13) {
	e.oldDist[e.oldDistPtr] = t.distance
	e.oldDistPtr = (e.oldDistPtr + 1) & 3
	e.lastDist, e.lastLength = t.distance, uint32(t.length)
}

func (e *encoder13) put(b *book13, symbol int) {
	c := b[symbol]
	e.bits.Write(uint64(c.code), uint(c.n))
}

// corrHuff gives the places their ranks again.
func corrHuff(set *[256]uint16, nToPl *[256]uint8) {
	for i := range set {
		set[i] = set[i]&^0xff | uint16(7-i>>5)
	}
	*nToPl = [256]uint8{}
	for rank := range 7 {
		nToPl[rank] = uint8((7 - rank) * 32)
	}
}

// book13 is the codes of one fixed table, by symbol. A length of 0 is a
// symbol without a code.
type book13 [257]struct {
	code uint16
	n    uint8
}

// cost is the length of the code of a symbol.
func (b *book13) cost(symbol int) int {
	return int(b[symbol].n)
}

type books13 struct {
	l1, l2, hf0, hf1, hf2, hf3, hf4 book13
}

// allBooks13 makes the codes of every fixed table, once.
var allBooks13 = sync.OnceValue(func() *books13 {
	return &books13{
		l1:  makeBook13(2, decL1, posL1),
		l2:  makeBook13(3, decL2, posL2),
		hf0: makeBook13(4, decHf0, posHf0),
		hf1: makeBook13(5, decHf1, posHf1),
		hf2: makeBook13(5, decHf2, posHf2),
		hf3: makeBook13(6, decHf3, posHf3),
		hf4: makeBook13(8, decHf4, posHf4),
	}
})

// makeBook13 inverts what the decoder does with a table: DecodeNum.
func makeBook13(start int, dec, pos []uint16) book13 {
	var b book13
	for symbol := range b {
		for n := start; n < len(pos) && n <= 16; n++ {
			i := n - start
			upper, previous := int(dec[i]), 0
			if i > 0 {
				previous = int(dec[i-1])
			}
			top := (upper - 1) &^ 0xf
			if top < previous {
				continue
			}
			base := int(pos[n])
			if symbol <= (top-previous)>>(16-n)+base {
				num := previous + (symbol-base)<<(16-n)
				b[symbol].code, b[symbol].n = uint16(num>>(16-n)), uint8(n)
				break
			}
		}
	}
	return b
}

var (
	decL1  = []uint16{0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff}
	posL1  = []uint16{0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32}
	decL2  = []uint16{0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff}
	posL2  = []uint16{0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36}
	decHf0 = []uint16{0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff}
	posHf0 = []uint16{0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33}
	decHf1 = []uint16{0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff}
	posHf1 = []uint16{0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127}
	decHf2 = []uint16{0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff}
	posHf2 = []uint16{0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0}
	decHf3 = []uint16{0x0800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff}
	posHf3 = []uint16{0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0}
	decHf4 = []uint16{0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff}
	posHf4 = []uint16{0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0}

	// The lengths of codes 1 and 3 are those of a stream outside of Buf60
	// mode, which the encoder never enters.
	shortLen1 = [...]uint8{1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4}
	shortXor1 = [...]uint8{0x00, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0}
	shortLen2 = [...]uint8{2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4}
	shortXor2 = [...]uint8{0x00, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0}
)
