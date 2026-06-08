package blockchain

import (
	"crypto/ecdsa"
	"fmt"
	"log"
	"time"
)

// Blockchain contém a cadeia de blocos e a lista de validadores autorizados
type Blockchain struct {
	Blocks              []Block
	AuthorizedValidators map[string]*ecdsa.PublicKey // Map string (ValidatorID) to public key
}

// NewBlockchain cria e inicializa uma nova blockchain com um bloco gênese
func NewBlockchain(validatorID string, privateKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey) *Blockchain {
	bc := &Blockchain{
		AuthorizedValidators: make(map[string]*ecdsa.PublicKey),
	}
	bc.AuthorizedValidators[validatorID] = publicKey

	genesisBlock := bc.CreateGenesisBlock(validatorID, privateKey)
	bc.Blocks = append(bc.Blocks, genesisBlock)
	return bc
}

// CreateGenesisBlock cria o primeiro bloco da blockchain, assinado por um validador
func (bc *Blockchain) CreateGenesisBlock(validatorID string, privateKey *ecdsa.PrivateKey) Block {
	genesisBlock := Block{
		Index:       0,
		Timestamp:   time.Now().Unix(),
		Data:        "Genesis Block",
		PrevHash:    []byte{}, // Primeiro bloco não tem hash anterior
		ValidatorID: validatorID,
	}
	genesisBlock.Hash = CalculateHash(genesisBlock) // Calcula o hash inicial

	signature, err := SignData(privateKey, genesisBlock.Hash)
	if err != nil {
		log.Fatalf("Erro ao assinar o bloco gênese: %v", err)
	}
	genesisBlock.Signature = signature

	return genesisBlock
}

// AddBlock adiciona um novo bloco à blockchain, se for válido
func (bc *Blockchain) AddBlock(data string, validatorID string, privateKey *ecdsa.PrivateKey) (Block, error) {
	oldBlock := bc.Blocks[len(bc.Blocks)-1]
	newBlock := Block{
		Index:       oldBlock.Index + 1,
		Timestamp:   time.Now().Unix(),
		Data:        data,
		PrevHash:    oldBlock.Hash,
		ValidatorID: validatorID,
	}
	newBlock.Hash = CalculateHash(newBlock)

	signature, err := SignData(privateKey, newBlock.Hash)
	if err != nil {
		return Block{}, fmt.Errorf("erro ao assinar o novo bloco: %w", err)
	}
	newBlock.Signature = signature

	if bc.IsBlockValid(newBlock, oldBlock) {
		bc.Blocks = append(bc.Blocks, newBlock)
		return newBlock, nil
	}
	return Block{}, fmt.Errorf("o novo bloco é inválido e não foi adicionado")
}

// IsBlockValid verifica a integridade de um novo bloco em relação ao bloco anterior e às regras PoA
func (bc *Blockchain) IsBlockValid(newBlock, oldBlock Block) bool {
	if oldBlock.Index+1 != newBlock.Index {
		fmt.Printf("Validação falhou: Índice incorreto. Esperado %d, Obtido %d\n", oldBlock.Index+1, newBlock.Index)
		return false
	}
	if string(oldBlock.Hash) != string(newBlock.PrevHash) {
		fmt.Printf("Validação falhou: Hash anterior não corresponde. Esperado %x, Obtido %x\n", oldBlock.Hash, newBlock.PrevHash)
		return false
	}
	// Recalcula o hash do novo bloco (exceto a assinatura) para verificar a integridade dos dados
	calculatedHash := CalculateHash(newBlock)
	if string(calculatedHash) != string(newBlock.Hash) {
		fmt.Printf("Validação falhou: Hash do novo bloco não corresponde ao calculado. Esperado %x, Obtido %x\n", calculatedHash, newBlock.Hash)
		return false
	}

	// --- Validação PoA ---
	publicKey, exists := bc.AuthorizedValidators[newBlock.ValidatorID]
	if !exists {
		fmt.Printf("Validação falhou: Validador '%s' não autorizado.\n", newBlock.ValidatorID)
		return false
	}

	// Verifica a assinatura do bloco
	if !VerifySignature(publicKey, newBlock.Hash, newBlock.Signature) {
		fmt.Printf("Validação falhou: Assinatura do bloco inválida para o validador '%s'.\n", newBlock.ValidatorID)
		return false
	}

	return true
}

// GetLatestBlock retorna o último bloco da blockchain
func (bc *Blockchain) GetLatestBlock() Block {
	return bc.Blocks[len(bc.Blocks)-1]
}

// PrintBlockchain imprime todos os blocos na blockchain
func (bc *Blockchain) PrintBlockchain() {
	fmt.Println("\n--- Blockchain Completa ---")
	for i, block := range bc.Blocks {
		fmt.Printf("Bloco %d:\n%s\n", i, block.String())
		fmt.Println("--------------------")
	}
}