package main

import (
	"dmodbus/blockchain" // Importa o pacote blockchain
	"fmt"
	"log"
)

func main() {
	fmt.Println("Iniciando a Prova de Conceito de Blockchain para Certificação Modbus...")

	// 1. Gerar chaves para os validadores
	privKeyA, pubKeyA, err := blockchain.GenerateKeyPair() // Chamar do pacote blockchain
	if err != nil {
		log.Fatalf("Erro ao gerar chave para Validador A: %v", err)
	}
	validatorIDA := blockchain.PublicKeyToString(pubKeyA) // Chamar do pacote blockchain

	privKeyB, pubKeyB, err := blockchain.GenerateKeyPair() // Chamar do pacote blockchain
	if err != nil {
		log.Fatalf("Erro ao gerar chave para Validador B: %v", err)
	}
	validatorIDB := blockchain.PublicKeyToString(pubKeyB) // Chamar do pacote blockchain

	fmt.Printf("Validador A (ID): %s\n", validatorIDA)
	fmt.Printf("Validador B (ID): %s\n\n", validatorIDB)

	// 2. Inicializar a Blockchain com o Validador A como criador do bloco gênese
	bc := blockchain.NewBlockchain(validatorIDA, privKeyA, pubKeyA)
	fmt.Println("Blockchain inicializada com Bloco Gênese assinado pelo Validador A.")

	// 3. Adicionar outro validador autorizado após a inicialização (opcional, pode ser feito no NewBlockchain)
	bc.AuthorizedValidators[validatorIDB] = pubKeyB

	// 4. Simular a adição de "certificados" Modbus
	dataCert1 := `{"deviceID": "MODBUS_DEV_001", "publicKeyHash": "hash_dev_001_pk", "status": "active", "issueDate": 1719705600}`
	block1, err := bc.AddBlock(dataCert1, validatorIDA, privKeyA)
	if err != nil {
		fmt.Printf("Erro ao adicionar Bloco 1: %v\n", err)
	} else {
		fmt.Printf("Bloco 1 adicionado com sucesso (assinado por Validador A).\n%s\n", block1.String())
	}

	dataCert2 := `{"deviceID": "MODBUS_DEV_002", "publicKeyHash": "hash_dev_002_pk", "status": "active", "issueDate": 1719792000}`
	block2, err := bc.AddBlock(dataCert2, validatorIDB, privKeyB)
	if err != nil {
		fmt.Printf("Erro ao adicionar Bloco 2: %v\n", err)
	} else {
		fmt.Printf("Bloco 2 adicionado com sucesso (assinado por Validador B).\n%s\n", block2.String())
	}

	dataRevoke1 := `{"deviceID": "MODBUS_DEV_001", "publicKeyHash": "hash_dev_001_pk", "status": "revoked", "revokeDate": 1719878400}`
	block3, err := bc.AddBlock(dataRevoke1, validatorIDA, privKeyA)
	if err != nil {
		fmt.Printf("Erro ao adicionar Bloco 3: %v\n", err)
	} else {
		fmt.Printf("Bloco 3 adicionado com sucesso (revogação de MODBUS_DEV_001, assinado por Validador A).\n%s\n", block3.String())
	}

	// 5. Simular uma tentativa de bloco inválido (validador não autorizado)
	fmt.Println("\n--- Tentando adicionar um bloco inválido (Validador Não Autorizado) ---")
	privKeyUnauthorized, _, _ := blockchain.GenerateKeyPair()
	unauthorizedValidatorID := blockchain.PublicKeyToString(&privKeyUnauthorized.PublicKey)

	dataInvalid := `{"deviceID": "MODBUS_DEV_999", "publicKeyHash": "fakehash", "status": "active"}`
	_, err = bc.AddBlock(dataInvalid, unauthorizedValidatorID, privKeyUnauthorized)
	if err != nil {
		fmt.Printf("Sucesso: Bloco de validador não autorizado foi rejeitado. Erro: %v\n", err)
	} else {
		fmt.Println("Erro: Bloco de validador não autorizado foi aceito (INESPERADO)!")
	}

	// 6. Simular uma tentativa de bloco inválido (assinatura inválida)
	fmt.Println("\n--- Tentando adicionar um bloco inválido (Assinatura Corrompida) ---")
	corruptedData := `{"deviceID": "MODBUS_DEV_888", "publicKeyHash": "anotherfakehash", "status": "active"}`

	tempBlock := blockchain.Block{
		Index:       bc.GetLatestBlock().Index + 1,
		Timestamp:   bc.GetLatestBlock().Timestamp,
		Data:        corruptedData,
		PrevHash:    bc.GetLatestBlock().Hash,
		ValidatorID: validatorIDA,
	}
	tempBlock.Hash = blockchain.CalculateHash(tempBlock)

	validSignature, err := blockchain.SignData(privKeyA, tempBlock.Hash)
	if err != nil {
		log.Fatal(err)
	}
	tempBlock.Signature = validSignature

	tempBlock.Data = "DATA_CORROMPIDA_INTENCIONALMENTE"

	if !bc.IsBlockValid(tempBlock, bc.GetLatestBlock()) {
		fmt.Println("Sucesso: Bloco com assinatura corrompida foi rejeitado (como esperado).")
	} else {
		fmt.Println("Erro: Bloco com assinatura corrompida foi aceito (INESPERADO)!")
	}

	// 7. Imprimir a blockchain completa no final
	bc.PrintBlockchain()

	fmt.Println("\nProva de Conceito concluída. Verifique os logs acima para o fluxo da blockchain.")
}