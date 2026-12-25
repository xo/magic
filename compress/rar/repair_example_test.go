package rar_test

import (
	"bytes"
	"fmt"
	"io"
	"log"

	"github.com/xo/magic/compress/rar"
)

// This example repairs an archive with its recovery record.
func ExampleRepair() {
	var out bytes.Buffer
	w, err := rar.NewWriter(&out, &rar.WriterOptions{Store: true, Recovery: 10})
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

	damaged := bytes.Replace(out.Bytes(), []byte("hello.txt"), []byte("jelly.txt"), 1)
	var fixed bytes.Buffer
	report, err := rar.Repair(&fixed, bytes.NewReader(damaged), int64(len(damaged)), nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(report.Verified, bytes.Equal(fixed.Bytes(), out.Bytes()))
	// Output: true true
}

type file struct{ bytes.Buffer }

func (*file) Close() error { return nil }

// This example makes a recovery volume for a set, and makes a missing volume
// again with it.
func ExampleRepairVolumes() {
	var files []*file
	w, err := rar.NewVolumeWriter(func(int) (io.WriteCloser, error) {
		files = append(files, new(file))
		return files[len(files)-1], nil
	}, &rar.WriterOptions{Store: true, VolumeSize: 200})
	if err != nil {
		log.Fatal(err)
	}
	f, err := w.Create("zeros")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := f.Write(make([]byte, 300)); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
	volumes := make([]rar.Volume, len(files))
	for i, f := range files {
		volumes[i] = rar.Volume{R: bytes.NewReader(f.Bytes()), Size: int64(f.Len())}
	}

	var list []rar.RecoveryVolume
	recovery := new(file)
	err = rar.CreateRecoveryVolumes(func(name string) (io.WriteCloser, error) {
		list = append(list, rar.RecoveryVolume{Name: name})
		return recovery, nil
	}, "set.part1.rar", volumes, 1, nil)
	if err != nil {
		log.Fatal(err)
	}
	list[0].R, list[0].Size = bytes.NewReader(recovery.Bytes()), int64(recovery.Len())

	volumes[1] = rar.Volume{}
	made := new(file)
	_, err = rar.RepairVolumes(func(volume int) (io.WriteCloser, error) {
		fmt.Println("volume", volume)
		return made, nil
	}, volumes, list, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(list[0].Name, bytes.Equal(made.Bytes(), files[1].Bytes()))
	// Output:
	// volume 1
	// set.part1.rev true
}
