module github.com/bugxhunter/xbug-drop

go 1.23

// ssh/knownhosts (in x/crypto) verifies the operator's host key; do not
// downgrade to ssh.InsecureIgnoreHostKey.
require golang.org/x/crypto v0.31.0

require golang.org/x/sys v0.28.0 // indirect
