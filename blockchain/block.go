package blockchain

//Cria um bloco da blockchain
import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
)

type Block struct {
	Index       int64
	Timestamp   int64
	Data        string //dados do certificado modbus
	PrevHash    []byte
	Hash        []byte
	ValidatorID string //ID da autoridade que criou o bloco
	Signature   []byte //Assinatura digital do bloco
}

// Calcula e gera a hash256 do bloco
func CalculateHash(block Block) []byte {

	record := strconv.FormatInt(block.Index, 10) +
		strconv.FormatInt(block.Timestamp, 10) +
		block.Data +
		hex.EncodeToString(block.PrevHash) +
		block.ValidatorID

	h := sha256.New()
	h.Write([]byte(record))
	return h.Sum(nil)
}

// Representação legivel do bloco.
func (b Block) String() string {
	return fmt.Sprintf("%d\nIndex: %d\nTimestamp: %d\nData: %s\nPrevHash: %x\nHash:"+
		"%x\nValidatorId: %s\nSignature: ",
		b.Index, b.Timestamp, b.Data, b.PrevHash, b.Hash, b.ValidatorID, b.Signature)
}
