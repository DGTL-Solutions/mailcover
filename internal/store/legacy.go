package store

import "crypto/rand"

// PutOldDevice attaches a device in the old format: label just random, account record without the
// trailing byte. Only tests use it (here and in other packages) to check that such devices keep working.
func (db *DB) PutOldDevice(acct [32]byte, pub []byte) error {
	return db.tx(func(tx *txn) error {
		a, _ := db.account(acct)
		var l [4]byte
		rand.Read(l[:])
		for i := range a.Labels {
			if a.Labels[i] == ([4]byte{}) {
				a.Labels[i] = l
				break
			}
		}
		id, k := deriveAcct(acct)
		i, _ := db.find(areaAcct, id)
		tx.put(areaAcct, i, seal(acctLen, id, k, a.marshal()[:1+4+MaxAddr*16+MaxDev*4+4+32+4]))
		kid, kk := deriveKey(pub)
		j, err := db.randomFreeSlot(areaAcct)
		if err != nil {
			return err
		}
		tx.put(areaAcct, j, seal(acctLen, kid, kk, append(append([]byte{recKey}, acct[:]...), l[:]...)))
		return nil
	})
}
