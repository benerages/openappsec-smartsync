// Added in the fork of benerages, see README.md

package handlers

import (
	"net/url"
	"os"
	"path"
	"strings"
)

// learnAllPathsEnv set to "true" turns the list below off
const learnAllPathsEnv = "LEARN_ALL_PATHS"

// Paths that only scanners ask for: files with passwords and keys, and one known hole. Each visit of a scanner may
// come from another address, so without this list they count as many users and make these paths look normal.
// Only paths that no service needs belong here, from the root of the site and in lower case. Not here, as they have
// legitimate uses: /.git/HEAD (cloning over plain HTTP), /.hg/, /.well-known/, /.DS_Store, /wp-login.php, /actuator/.
var neverLearnedFiles = map[string]bool{
	"/.env":            true,
	"/.env.backup":     true,
	"/.env.bak":        true,
	"/.env.dev":        true,
	"/.env.local":      true,
	"/.env.old":        true,
	"/.env.prod":       true,
	"/.env.production": true,
	"/.env.save":       true,
	"/.env.staging":    true,

	"/.git-credentials": true,
	"/.git/config":      true,
	"/.git/index":       true,

	"/.aws/config":         true,
	"/.aws/credentials":    true,
	"/.docker/config.json": true,
	"/.kube/config":        true,

	"/.htpasswd":         true,
	"/.my.cnf":           true,
	"/.netrc":            true,
	"/.npmrc":            true,
	"/.pgpass":           true,
	"/.pypirc":           true,
	"/.vscode/sftp.json": true,

	"/.bash_history":  true,
	"/.mysql_history": true,
	"/.zsh_history":   true,

	"/wp-config.php.bak":  true,
	"/wp-config.php.old":  true,
	"/wp-config.php.save": true,
	"/wp-config.php.swp":  true,
	"/wp-config.php.txt":  true,
	"/wp-config.php~":     true,

	"/vendor/phpunit/phpunit/src/util/php/eval-stdin.php": true,
}

// with everything below them
var neverLearnedDirs = []string{"/.git/logs", "/.ssh", "/.svn"}

func learnAllPaths() bool {
	return strings.EqualFold(os.Getenv(learnAllPathsEnv), "true")
}

// isNeverLearned tells whether a key is a path of the list. The agent writes the path as it was requested,
// so other ways to write the same path are recognised as well.
func isNeverLearned(key string) bool {
	location, requested, _ := strings.Cut(key, "#")
	if (location != "url" && location != "body") || !strings.HasPrefix(requested, "/") {
		return false
	}
	if decoded, err := url.PathUnescape(requested); err == nil {
		requested = decoded
	}
	requested = strings.ToLower(path.Clean(requested))
	if neverLearnedFiles[requested] {
		return true
	}
	for _, dir := range neverLearnedDirs {
		if requested == dir || strings.HasPrefix(requested, dir+"/") {
			return true
		}
	}
	return false
}
