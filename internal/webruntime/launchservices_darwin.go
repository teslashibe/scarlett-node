package webruntime

import (
	"os/exec"
	"path/filepath"
	"strings"
)

const lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

func unregisterApp(app string) {
	if app == "" {
		return
	}
	paths := []string{}
	nested, _ := filepath.Glob(filepath.Join(app, "Contents", "Frameworks", "*.framework", "Versions", "*", "Helpers", "*.app"))
	for _, p := range nested {
		if !strings.Contains(p, string(filepath.Separator)+"Current"+string(filepath.Separator)) {
			paths = append(paths, p)
		}
	}
	paths = append(paths, app)
	_ = exec.Command(lsregister, append([]string{"-u"}, paths...)...).Run()
}
