// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the audio part of src/codec/rar20/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: the coder is a method of its state.

package pack

import "github.com/xo/magic/compress/rar/internal/match"

const (
	audioCount20  = 257
	maxChannels20 = 4
)

// audioState20 predicts the next sample of a channel, as the decoder does.
type audioState20 struct {
	k                   [5]int32
	d1, d2, d3, d4      int32
	lastDelta, lastChar int32
	count               uint32
	dif                 [11]uint32
}

// audioCoder20 is the state of the audio channels between two blocks.
type audioCoder20 struct {
	states       [maxChannels20]audioState20
	channelDelta int32
	channel      int
}

// code codes a block with that many channels.
func (c *audioCoder20) code(input []byte, channels int, more bool) *match.BitWriter {
	if c.channel >= channels {
		c.channel = 0
	}
	first := c.channel
	deltas := c.deltas(input, channels)
	levels := make([]uint8, 0, audioCount20*channels)
	for channel := range channels {
		var freqs [audioCount20]int
		for i := (channel - first + channels) % channels; i < len(deltas); i += channels {
			freqs[deltas[i]]++
		}
		if more && channel == c.channel {
			freqs[256]++
		}
		levels = match.Lengths(levels, freqs[:], match.MaxCodeBits)
	}

	w := match.NewBitWriter(make([]byte, 0, len(input)+1024))
	// This is an audio block that does not keep the table before it.
	w.Write(2, 2)
	w.Write(uint64(channels-1), 2)
	writeLevels20(w, levels)
	var codes [maxChannels20][]match.Code
	for channel := range channels {
		codes[channel] = match.Codes(nil, levels[channel*audioCount20:(channel+1)*audioCount20])
	}
	channel := first
	for _, d := range deltas {
		w.WriteCode(codes[channel][d])
		channel++
		if channel == channels {
			channel = 0
		}
	}
	if more {
		w.WriteCode(codes[c.channel][256])
	}
	return w
}

// deltas gives the difference of each byte from its prediction.
func (c *audioCoder20) deltas(input []byte, channels int) []byte {
	out := make([]byte, len(input))
	for i, b := range input {
		s := &c.states[c.channel]
		c.channel++
		if c.channel == channels {
			c.channel = 0
		}
		s.count++
		s.d4 = s.d3
		s.d3 = s.d2
		s.d2 = s.lastDelta - s.d1
		s.d1 = s.lastDelta

		predicted := 8*s.lastChar + s.k[0]*s.d1 + s.k[1]*s.d2 + s.k[2]*s.d3 + s.k[3]*s.d4 +
			s.k[4]*c.channelDelta
		delta := byte(predicted>>3) - b
		out[i] = delta

		d := int32(int8(delta)) << 3
		s.dif[0] += distance20(d, 0)
		s.dif[1] += distance20(d, s.d1)
		s.dif[2] += distance20(d, -s.d1)
		s.dif[3] += distance20(d, s.d2)
		s.dif[4] += distance20(d, -s.d2)
		s.dif[5] += distance20(d, s.d3)
		s.dif[6] += distance20(d, -s.d3)
		s.dif[7] += distance20(d, s.d4)
		s.dif[8] += distance20(d, -s.d4)
		s.dif[9] += distance20(d, c.channelDelta)
		s.dif[10] += distance20(d, -c.channelDelta)

		c.channelDelta = int32(int8(b - byte(s.lastChar)))
		s.lastDelta = c.channelDelta
		s.lastChar = int32(b)
		if s.count&0x1f == 0 {
			s.adapt()
		}
	}
	return out
}

func distance20(a, b int32) uint32 {
	if d := a - b; d >= 0 {
		return uint32(d)
	}
	return uint32(b - a)
}

// adapt moves the weight whose change gives the best predictions.
func (s *audioState20) adapt() {
	best, least := 0, s.dif[0]
	for i, v := range s.dif {
		if v < least {
			best, least = i, v
		}
	}
	s.dif = [11]uint32{}
	if best == 0 {
		return
	}
	k := &s.k[(best-1)/2]
	if best%2 == 1 {
		if *k >= -16 {
			*k--
		}
	} else if *k < 16 {
		*k++
	}
}
