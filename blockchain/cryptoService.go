// dmodbus/blockchain/crypto.go
package blockchain // Este pacote deve conter as funções de criptografia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
)

// GenerateKeyPair gera um novo par de chaves ECDSA.
func GenerateKeyPair() (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) { // 'G' maiúsculo para exportar
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("error in generate private key: %w", err)
	}
	publicKey := &privateKey.PublicKey
	return privateKey, publicKey, nil
}

// SignData assina um hash de dados com a chave privada fornecida.
func SignData(privateKey *ecdsa.PrivateKey, dataHash []byte) ([]byte, error) { // 'S' maiúsculo para exportar
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, dataHash)
	if err != nil {
		return nil, fmt.Errorf("falha ao assinar os dados: %w", err)
	}
	// Concatena r e s para formar a assinatura
	signature := append(r.Bytes(), s.Bytes()...)
	return signature, nil
}

// VerifySignature verifica uma assinatura usando o hash dos dados e a chave pública.
func VerifySignature(publicKey *ecdsa.PublicKey, dataHash, signature []byte) bool { // 'V' maiúsculo para exportar
	if len(signature) != 64 { // Para P256, r e s são 32 bytes cada, total 64 bytes
		return false
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:]) // CORREÇÃO AQUI: era signature[:32] novamente

	return ecdsa.Verify(publicKey, dataHash, r, s)
}

// PublicKeyToString converte uma chave pública ECDSA para uma string hex (para usar como ID de validador).
func PublicKeyToString(pubKey *ecdsa.PublicKey) string { // 'P' maiúsculo e nome consistente
	return hex.EncodeToString(elliptic.Marshal(pubKey.Curve, pubKey.X, pubKey.Y))
}

// StringToPublicKey converte uma string hex de volta para uma chave pública ECDSA.
func StringToPublicKey(pubKeyString string) (*ecdsa.PublicKey, error) { // 'S' maiúsculo e nome consistente
	decoded, err := hex.DecodeString(pubKeyString)
	if err != nil {
		return nil, fmt.Errorf("failure to decode public key: %w", err)
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), decoded)
	if x == nil || y == nil {
		return nil, fmt.Errorf("fail to convert public key")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}