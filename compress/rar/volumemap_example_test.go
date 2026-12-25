package rar_test

import (
	"bytes"
	"fmt"
	"io"
	"log"

	"github.com/xo/magic/compress/rar"
)

type volumeBuffer struct{ bytes.Buffer }

func (*volumeBuffer) Close() error { return nil }

// This program gets the volumes of a stored set in the wrong order, and puts the
// bytes of the file in their places.
func ExampleVolumeMap() {
	var volumes []*volumeBuffer
	w, err := rar.NewVolumeWriter(func(int) (io.WriteCloser, error) {
		volumes = append(volumes, new(volumeBuffer))
		return volumes[len(volumes)-1], nil
	}, &rar.WriterOptions{Store: true, VolumeSize: 130})
	if err != nil {
		log.Fatal(err)
	}
	f, err := w.Create("hello.txt")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.WriteString(f, "The bytes of this file are in two volumes."); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	m := rar.NewVolumeMap(nil)
	for range volumes {
		m.AddVolume("", 0)
	}
	packed := make([]byte, 100) // A program can use a file here.
	for i := len(volumes) - 1; i >= 0; i-- {
		changed, err := m.Offer(i, 0, volumes[i].Bytes())
		if err != nil {
			log.Fatal(err)
		}
		for _, r := range changed {
			for _, s := range m.Place(r.Volume, r.Offset, r.Size) {
				if s.Kind == rar.SegmentFile {
					copy(packed[s.DataOffset:], volumes[r.Volume].Bytes()[s.Offset:s.Offset+s.Size])
				}
			}
		}
	}
	for _, file := range m.Files() {
		rc, err := file.Open(bytes.NewReader(packed))
		if err != nil {
			log.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s, in %d volumes: %s\n", file.Name, len(file.Parts), data)
	}
	// Output: hello.txt, in 2 volumes: The bytes of this file are in two volumes.
}
