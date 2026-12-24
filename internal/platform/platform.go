// Package platform contains the operating-system specific parts. Windows is
// the supported target; Linux exists so the engine can be developed and tested.
package platform

type Process struct {
	Name string `json:"name"`
	Path string `json:"path"`
}
