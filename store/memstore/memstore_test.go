package memstore_test

import (
	"testing"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/store/memstore"
	"github.com/neghi14/any-auth/store/storetest"
)

func TestStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) auth.Store {
		return memstore.New()
	})
}
