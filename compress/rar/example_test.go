package rar_test

import (
	"bytes"
	"fmt"
	"io"
	"log"

	"github.com/xo/magic/compress/rar"
)

func Example() {
	var out bytes.Buffer
	w, err := rar.NewWriter(&out, &rar.WriterOptions{Level: 5, Recovery: 3})
	if err != nil {
		log.Fatal(err)
	}
	f, err := w.Create("hello.txt")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.WriteString(f, "hello"); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	r, err := rar.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()), nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, file := range r.Files {
		rc, err := file.Open()
		if err != nil {
			log.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s: %s\n", file.Name, data)
	}
	// Output: hello.txt: hello
}

// This program deletes a file from an archive.
func ExampleWriter_Copy() {
	var old, changed bytes.Buffer
	w, err := rar.NewWriter(&old, nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if _, err := w.Create(name); err != nil {
			log.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	r, err := rar.NewReader(bytes.NewReader(old.Bytes()), int64(old.Len()), nil)
	if err != nil {
		log.Fatal(err)
	}
	opts, err := r.WriterOptions()
	if err != nil {
		log.Fatal(err)
	}
	if w, err = rar.NewWriter(&changed, opts); err != nil {
		log.Fatal(err)
	}
	for _, f := range r.Files {
		if f.Name == "b.txt" {
			continue
		}
		if err := w.Copy(f); err != nil {
			log.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	r, err = rar.NewReader(bytes.NewReader(changed.Bytes()), int64(changed.Len()), nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range r.Files {
		fmt.Println(f.Name)
	}
	// Output:
	// a.txt
	// c.txt
}
