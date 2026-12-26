//go:build with_gvisor

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/net/proxy"
	"marko.local/capture"
)

func run(input *bufio.Reader) error {
	line, err := input.ReadSlice('\n')
	if err != nil {
		return err
	}
	var config struct {
		Ingress  netip.AddrPort
		Username string
		Password string
		Private  []netip.Prefix
		Egress   string
	}
	if err = json.Unmarshal(line, &config); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	capture.EnableFlowEvents()
	var auth *proxy.Auth
	if config.Password != "" {
		user := config.Username
		if user == "" {
			user = "marko"
		}
		auth = &proxy.Auth{User: user, Password: config.Password}
	}
	port, err := capture.New(ctx, config.Ingress, auth, config.Private)
	if err != nil {
		return err
	}
	defer port.Close()
	ring, adapterName, err := openRing(config.Egress, config.Private)
	if err != nil {
		return err
	}
	// Join concurrent closes: ring.Close alone lets a second caller
	// return before the first caller has finished releasing Wintun.
	release := sync.OnceFunc(func() {
		cancel()
		if err := ring.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	})
	defer release()
	watchSessionEnd(release)
	errs := make(chan error, 3)
	go func() { _, err := io.Copy(io.Discard, input); errs <- err }()
	go func() {
		packet := make([]byte, 65536)
		for {
			n, err := ring.Read(packet)
			if err != nil {
				errs <- err
				return
			}
			port.Inject(packet[:n])
		}
	}()
	go func() {
		for {
			packet := port.Receive(ctx)
			if packet == nil {
				return
			}
			n, err := ring.Write(packet)
			if err != nil {
				errs <- err
				return
			}
			if n != 0 && n != len(packet) {
				errs <- io.ErrShortWrite
				return
			}
		}
	}()
	if adapterName != "" {
		if _, err = fmt.Fprintf(os.Stdout, "ready %s\n", adapterName); err != nil {
			return err
		}
	} else if _, err = fmt.Fprintln(os.Stdout, "ready"); err != nil {
		return err
	}
	return <-errs
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--debug-inventory" {
		if err := debugInventory(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--debug-force" {
		os.Exit(debugForce(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == "--verify-release" {
		state, err := verifyRelease(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(state)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--topology" {
		r, e := discover()
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		r.classifyShadows("")
		json.NewEncoder(os.Stdout).Encode(r)
		return
	}

	if len(os.Args) == 3 && os.Args[1] == "--probe" {
		data, err := probe(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Stdout.Write(data)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--shared" {
		if err := runShared(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--wg" {
		if err := runWG(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--remove-adapter" {
		if err := removeOwnedAdapter(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if (len(os.Args) == 3 || len(os.Args) == 4) && os.Args[1] == "--inspect-orphan" {
		owned := ""
		if len(os.Args) == 4 {
			owned = os.Args[3]
		}
		rep := inspectOrphanCapture(os.Args[2], owned)
		_ = json.NewEncoder(os.Stdout).Encode(rep)
		if !rep.OK {
			fmt.Fprintln(os.Stderr, rep.Error)
			os.Exit(1)
		}
		return
	}
	if (len(os.Args) == 4 || len(os.Args) == 5) && os.Args[1] == "--remove-orphan" {
		owned := ""
		if len(os.Args) == 5 {
			owned = os.Args[4]
		}
		rep := removeOrphanCapture(os.Args[2], os.Args[3], owned)
		_ = json.NewEncoder(os.Stdout).Encode(rep)
		if !rep.OK {
			fmt.Fprintln(os.Stderr, rep.Error)
			os.Exit(1)
		}
		return
	}
	if err := run(bufio.NewReaderSize(os.Stdin, 65536)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
