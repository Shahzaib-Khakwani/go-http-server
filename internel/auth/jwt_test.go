package auth

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMakeJWTAndValidateJWT(t *testing.T) {
	userID := uuid.MustParse("12345678-1234-1234-1234-123456789012")
	tokenSecret := "test-secret"
	expiresIn := time.Hour

	// Test creating and validating a valid token
	tokenString, err := MakeJWT(userID, tokenSecret, expiresIn)
	if err != nil {
		t.Fatalf("MakeJWT failed: %v", err)
	}

	validatedID, err := ValidateJWT(tokenString, tokenSecret)
	if err != nil {
		t.Fatalf("ValidateJWT failed: %v", err)
	}

	if validatedID != userID {
		t.Errorf("Expected userID %v, got %v", userID, validatedID)
	}
}

func TestValidateJWTExpired(t *testing.T) {
	userID := uuid.MustParse("12345678-1234-1234-1234-123456789012")
	tokenSecret := "test-secret"

	// Create token that expires immediately
	tokenString, err := MakeJWT(userID, tokenSecret, -time.Second)
	if err != nil {
		t.Fatalf("MakeJWT failed: %v", err)
	}

	// Should fail validation due to expiration
	_, err = ValidateJWT(tokenString, tokenSecret)
	if err == nil {
		t.Error("Expected error for expired token, got nil")
	}
}

func TestValidateJWTWrongSecret(t *testing.T) {
	userID := uuid.MustParse("12345678-1234-1234-1234-123456789012")

	// Create token with one secret
	tokenString, err := MakeJWT(userID, "correct-secret", time.Hour)
	if err != nil {
		t.Fatalf("MakeJWT failed: %v", err)
	}

	// Validate with wrong secret
	_, err = ValidateJWT(tokenString, "wrong-secret")
	if err == nil {
		t.Error("Expected error for wrong secret, got nil")
	}
}

func TestValidateJWTInvalidFormat(t *testing.T) {
	_, err := ValidateJWT("not-a-valid-token", "secret")
	if err == nil {
		t.Error("Expected error for invalid token format, got nil")
	}
}
