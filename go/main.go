package main

import (
	"encoding/hex"
	"fmt"
	"os"
)

func usage() {
	fmt.Fprintf(os.Stderr, "Usage:\n"+
		"  secure-pq-chat host [flags]              Start headless blind-router host and print a tc4. invite\n"+
		"  secure-pq-chat join --nick <name> [flags] Join a server with a tc4. invite (and optional password)\n"+
		"  secure-pq-chat keygen-id <path>          Generate a 0600 Ed25519 identity file and print its public key\n\n"+
		"Passwords and invites are never accepted as literal CLI arguments or environment variables.\n"+
		"Use hidden prompts or 0600 files. Neither host nor client writes chat history to disk.\n")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "host", "join":
		if err := runRelayCommand(os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "secure-pq-chat: %v\n", err)
			os.Exit(1)
		}
	case "keygen-id":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: secure-pq-chat keygen-id <path>")
			os.Exit(2)
		}
		pub, err := generateIdentityFile(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen-id: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(hex.EncodeToString(pub[:]))
	default:
		usage()
		os.Exit(2)
	}
}
