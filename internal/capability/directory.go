package capability

import (
	"encoding/json"
	"net/http"
)

const DiscoveryPath = "/.well-known/agent-capabilities"

type Directory struct {
	catalog Catalog
	digest  string
}

func NewDirectory(catalog Catalog) (*Directory, error) {
	digest, err := catalog.Digest()
	if err != nil {
		return nil, err
	}
	return &Directory{catalog: catalog, digest: digest}, nil
}

func (d *Directory) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != DiscoveryPath {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "public, max-age=60")
	writer.Header().Set("ETag", `"`+d.digest+`"`)
	_ = json.NewEncoder(writer).Encode(d.catalog)
}
