// SPDX-License-Identifier: BUSL-1.1

package expurgation

import (
	"strings"
	"testing"
	"time"

	"github.com/xsom-consulting/secret-guard/detect"
)

// TestExpurgateLoneCarriageReturn : un retour chariot seul après une valeur (barre de progression d'un terminal) ne fait
// pas boucler l'expurgation ; la valeur est remplacée. L'appelant dépassait son délai et retirait le texte entier.
func TestExpurgateLoneCarriageReturn(t *testing.T) {
	rules := loadInitialRules(t)
	value := "Zk3v9Qm2" + "Xw7Lr5Tb8Nd4"
	for _, text := range []string{
		"password=" + value + "\rb", "password=" + value + "\r\rsuite\n", "export A=" + "gh" + "p_" + strings.Repeat("aB3", 12) + "\rfin",
		"10 %\rpassword=" + value + "\r100 %\n",
	} {
		done := make(chan string, 1)
		go func() {
			out, _, result := ExpurgateAndRescan([]byte(text), rules, nil, Options{}, fixedOrdinal(1))
			if result.Failure != detect.SanitizeNone {
				out = []byte("échec " + string(result.Failure))
			}
			done <- string(out)
		}()
		select {
		case out := <-done:
			if strings.Contains(out, value) || !strings.Contains(out, "[secret masqué par xSOM n°1") {
				t.Errorf("%q : rendu %q", text, out)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%q : l'expurgation ne finit pas", text)
		}
	}
}
