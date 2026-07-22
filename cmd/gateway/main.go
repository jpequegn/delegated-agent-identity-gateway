package main

import (
	"fmt"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/version"
)

func main() {
	fmt.Printf("delegated-agent-identity-gateway %s\n", version.Current)
}
