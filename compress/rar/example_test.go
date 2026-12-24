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
