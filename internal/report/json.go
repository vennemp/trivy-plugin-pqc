package report

import (
	"encoding/json"
	"io"

	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

// WriteJSON renders the native ScanReport as pretty-printed JSON.
func WriteJSON(w io.Writer, rep *model.ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
