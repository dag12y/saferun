package sandbox

import (
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	DefaultRegistry  = "docker.io"
	DefaultImageName = "dag12y/saferun-node"
	DefaultImageTag  = "1.0.0"
	DefaultImage     = DefaultRegistry + "/" + DefaultImageName + ":" + DefaultImageTag
)

type Config struct {
	Image        string
	Network      string
	AllowedHosts []string
	egressVolume string
	Memory       string
	CPUs         string
	Workspace    string
	PidsLimit    int
	Timeout      time.Duration
	Output       io.Writer
	ProjectDir   string
}

func DefaultConfig() Config {
	return Config{
		Image:     DefaultImage,
		Network:   networkFiltered,
		Memory:    "512m",
		CPUs:      "1",
		Workspace: filepath.Join(os.TempDir(), "saferun-workspace"),
		PidsLimit: 128,
		Timeout:   5 * time.Minute,
		Output:    os.Stdout,
	}
}
