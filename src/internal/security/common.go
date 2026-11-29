package security

import (
	_ "embed"
	"sort"
	"strings"
	"sync"
)

// commonPasswords is the NCSC "100k most used passwords" list from SecLists
// (MIT licensed, see common_passwords_LICENSE.txt), reduced to the entries of
// 8 to 64 printable ASCII characters, lowercased, de-duplicated and sorted.
// Shorter entries are omitted because the length rule already rejects them.
//
//go:embed common_passwords.txt
var commonPasswords string

var commonList = sync.OnceValue(func() []string {
	lines := strings.Split(strings.TrimSpace(commonPasswords), "\n")
	sort.Strings(lines) // already sorted; this keeps the search correct if the file is edited by hand
	return lines
})

// IsCommonPassword reports whether password, compared case-insensitively,
// appears on the embedded list of passwords seen most often in breaches.
// NIST SP 800-63B (section 3.1.1.2) asks verifiers to reject such passwords.
// The check is local: no password or hash of one ever leaves the process.
func IsCommonPassword(password string) bool {
	p := strings.ToLower(password)
	list := commonList()
	i := sort.SearchStrings(list, p)
	return i < len(list) && list[i] == p
}
