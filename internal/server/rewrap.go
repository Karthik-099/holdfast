package server

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// sealedColumns lists every encrypted column with the additional data its rows are bound to.
var sealedColumns = []struct{ table, column, adPrefix string }{
	{"integrations", "secrets", ""},
	{"agents", "secrets", ""},
	{"connectors", "secrets", "connector:"},
	{"live_canaries", "sealed", ""},
	{"run_canaries", "sealed", runCanaryAD},
}

// RewrapSecrets re-encrypts every stored secret not yet sealed under the primary key (after a key rotation, or
// in the pre-keyring layout). It runs at start-up; replicas starting together serialise on an advisory lock.
func (s *Server) RewrapSecrets(ctx context.Context) (int, error) {
	if s.box == nil {
		return 0, nil
	}
	n := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727002)`); err != nil {
			return err
		}
		for _, c := range sealedColumns {
			// table and column names come from the constant list above, never from input
			rows, err := tx.Query(ctx, `SELECT id::text, `+c.column+` FROM `+c.table+` WHERE `+c.column+` IS NOT NULL FOR UPDATE`) //nolint:gosec // G202: constant identifiers
			if err != nil {
				return err
			}
			type row struct {
				id   string
				blob []byte
			}
			list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
				var x row
				return x, r.Scan(&x.id, &x.blob)
			})
			if err != nil {
				return err
			}
			for _, x := range list {
				if len(x.blob) == 0 || s.box.Current(x.blob) {
					continue
				}
				ad := []byte(c.adPrefix + x.id)
				plain, err := s.box.Open(x.blob, ad)
				if err != nil {
					s.Log.Warn("secret cannot be decrypted with any configured key; left as is", "table", c.table, "id", x.id, "err", err)
					continue
				}
				blob, err := s.box.Seal(plain, ad)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE `+c.table+` SET `+c.column+`=$2 WHERE id::text=$1`, x.id, blob); err != nil { //nolint:gosec // G202: constant identifiers
					return err
				}
				n++
			}
		}
		return nil
	})
	return n, err
}
