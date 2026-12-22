package secret

import (
	"context"
	"errors"
	"testing"
)

func TestGetReadsOnlyModelKeys(t *testing.T) {
	m := &Memory{}
	if err := m.Save("pin:phone", "1234"); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(ModelKeyAccount("anthropic"), "sk-test"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, err := Get(ctx, m, "pin:phone"); !errors.Is(err, ErrNotModelKey) || got != "" {
		t.Fatalf("Get(pin) = %q, %v; want ErrNotModelKey", got, err)
	}
	if got, err := Get(ctx, m, ModelKeyAccount("anthropic")); err != nil || got != "sk-test" {
		t.Fatalf("Get(model key) = %q, %v", got, err)
	}
	if _, err := Get(ctx, m, ModelKeyAccount("openai")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(missing model key) err = %v; want ErrNotFound", err)
	}
}

func TestGetPINRestoresSavedPINWithoutPrompt(t *testing.T) {
	asked := false
	m := &Memory{Confirm: func(string) error {
		asked = true
		return ErrCancelled
	}}
	if err := m.Save(PINAccount("ipad"), "2580"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, err := GetPIN(ctx, m, "ipad"); err != nil || got != "2580" || asked {
		t.Fatalf("GetPIN(ipad) = %q, %v (asked=%v); want 2580, nil", got, err, asked)
	}
	if _, err := GetPIN(ctx, m, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetPIN(empty) err = %v; want ErrNotFound", err)
	}
	if _, err := GetPIN(ctx, m, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetPIN(missing) err = %v; want ErrNotFound", err)
	}
	if _, err := GetPIN(ctx, unsupported{}, "ipad"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("GetPIN(unsupported) err = %v; want ErrUnsupported", err)
	}
}
