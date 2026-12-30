package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DIYgod/pinky/internal/screen"
)

// TestPhoneCredentials: on a phone, typing into a password or code field
// is refused while PhoneCredentials is off (the default), and asks under
// the credentials rule while it is on; Always allow lifts that ask in one
// app. The phone's own passcode stays refused, read-only mode still
// refuses, and virtual phones go by VirtualCredentials as before.
func TestPhoneCredentials(t *testing.T) {
	dir := t.TempDir()
	rules, apps := filepath.Join(dir, "rules.yaml"), filepath.Join(dir, "apps.yaml")
	e, err := Load(rules, apps)
	if err != nil {
		t.Fatal(err)
	}
	app := screen.App{ID: "com.example.shop", Name: "Shop"}
	field := func(label string, states ...string) *screen.Element {
		return &screen.Element{Role: screen.RoleInput, Label: label, States: states}
	}
	pw := Input{Op: OpType, App: app, Text: "hunter2", Target: field("Password", screen.StatePassword)}
	otp := Input{Op: OpType, App: app, Text: "123456", Target: field("Verification code")}
	virtual := func(in Input) Input { in.Virtual = true; return in }

	// Off by default.
	if e.PhoneCredentials() {
		t.Fatal("on by default")
	}
	for _, in := range []Input{pw, otp, virtual(pw)} {
		if v := e.Evaluate(in); v.Decision != Deny || v.Rule != RuleCredentials {
			t.Fatalf("off: %+v", v)
		}
	}

	// On: a phone asks, a virtual phone is refused as before.
	if err := e.SetPhoneCredentials(true); err != nil {
		t.Fatal(err)
	}
	for _, in := range []Input{pw, otp} {
		v := e.Evaluate(in)
		if v.Decision != Ask || v.Rule != RuleCredentials || len(v.Asks) == 0 || v.Asks[0] != RuleCredentials {
			t.Fatalf("on, a phone: %+v", v)
		}
		if !strings.Contains(v.Reason, "Shop") {
			t.Errorf("the ask does not name the app: %q", v.Reason)
		}
	}
	if v := e.Evaluate(virtual(pw)); v.Decision != Deny || v.Rule != RuleCredentials {
		t.Fatalf("on, a virtual phone without VirtualCredentials: %+v", v)
	}
	if e.CredentialTypingAllowed(false) {
		t.Fatal("the hidden keypad and unknown focus are lifted on a phone")
	}
	if v := e.Evaluate(Input{Op: OpType, App: app, Text: "hi", Target: field("Name")}); v.Rule == RuleCredentials {
		t.Fatalf("an ordinary field: %+v", v)
	}

	// The phone's own passcode: never.
	withApp := func(id, name string) Input { in := pw; in.App = screen.App{ID: id, Name: name}; return in }
	withField := func(label string) Input { in := pw; in.Target = field(label, screen.StatePassword); return in }
	locked, prompt := pw, pw
	locked.Screen = &screen.Screen{App: app, Locked: true}
	prompt.Screen = &screen.Screen{App: app, Elements: []screen.Element{{Role: screen.RoleText, Label: "Enter iPhone Passcode"}}}
	lock := map[string]Input{
		"locked":      locked,
		"springboard": withApp("com.apple.springboard", "SpringBoard"),
		"face id":     withApp("com.apple.CoreAuthUI", "Face ID"),
		"settings":    withApp("com.android.settings", "Settings"),
		"systemui":    withApp("com.android.systemui", "System UI"),
		"no app":      withApp("", ""),
		"prompt":      prompt,
		"field":       withField("Confirm your PIN"),
		"chinese":     withField("输入锁屏密码"),
	}
	for name, in := range lock {
		v := e.Evaluate(in)
		if v.Decision != Deny || v.Rule != RuleCredentials || !strings.Contains(v.Reason, "phone's own passcode") {
			t.Errorf("%s: %+v", name, v)
		}
	}

	// Always allow lifts the ask in that app only, never the passcode.
	if _, err := e.Exempt([]string{RuleCredentials}, app); err != nil {
		t.Fatal(err)
	}
	if v := e.Evaluate(pw); v.Decision != Allow {
		t.Fatalf("always allowed: %+v", v)
	}
	other := pw
	other.App = screen.App{ID: "com.example.other", Name: "Other"}
	if v := e.Evaluate(other); v.Decision != Ask {
		t.Fatalf("another app: %+v", v)
	}
	for name, in := range lock {
		if in.App == app {
			if v := e.Evaluate(in); v.Decision != Deny {
				t.Errorf("%s, always allowed: %+v", name, v)
			}
		}
	}

	// Read-only mode refuses it, as any typing outside search fields.
	ro := pw
	ro.ReadOnly = true
	if v := e.Evaluate(ro); v.Decision != Deny || v.Rule != RuleReadOnly {
		t.Fatalf("read-only: %+v", v)
	}

	// Virtual phones as before: VirtualCredentials lets them type without
	// asking.
	if err := e.SetVirtualCredentials(true); err != nil {
		t.Fatal(err)
	}
	if v := e.Evaluate(virtual(other)); v.Decision != Allow {
		t.Fatalf("a virtual phone with VirtualCredentials: %+v", v)
	}

	// Saved, and off takes it back, the exemption notwithstanding.
	b, err := os.ReadFile(rules)
	if err != nil || !strings.Contains(string(b), "phone_credentials: true") {
		t.Fatalf("not saved: %v\n%s", err, b)
	}
	e2, err := Load(rules, apps)
	if err != nil {
		t.Fatal(err)
	}
	if !e2.PhoneCredentials() {
		t.Fatal("lost after a restart")
	}
	if err := e2.SetPhoneCredentials(false); err != nil {
		t.Fatal(err)
	}
	if v := e2.Evaluate(pw); v.Decision != Deny || v.Rule != RuleCredentials {
		t.Fatalf("off again, always allowed: %+v", v)
	}
	if b, _ := os.ReadFile(rules); strings.Contains(string(b), "\nphone_credentials:") {
		t.Errorf("off is written out:\n%s", b)
	}
}

func TestPhoneCredentialsWithoutAsking(t *testing.T) {
	dir := t.TempDir()
	rules, apps := filepath.Join(dir, "rules.yaml"), filepath.Join(dir, "apps.yaml")
	e, err := Load(rules, apps)
	if err != nil {
		t.Fatal(err)
	}
	app := screen.App{ID: "com.example.shop", Name: "Shop"}
	field := func(label string, states ...string) *screen.Element {
		return &screen.Element{Role: screen.RoleInput, Label: label, States: states}
	}
	pw := Input{Op: OpType, App: app, Text: "hunter2", Target: field("Password", screen.StatePassword)}
	otp := Input{Op: OpType, App: app, Text: "123456", Target: field("Verification code")}

	if e.PhoneCredentialsWithoutAsking() || e.CredentialTypingAllowed(false) {
		t.Fatal("on by default")
	}
	if err := e.SetPhoneCredentialsWithoutAsking(true); err != nil {
		t.Fatal(err)
	}
	if !e.PhoneCredentialsWithoutAsking() || !e.CredentialTypingAllowed(false) {
		t.Fatal("not enabled")
	}
	for _, in := range []Input{pw, otp} {
		if v := e.Evaluate(in); v.Decision != Allow {
			t.Fatalf("expected Allow without asking, got %+v", v)
		}
	}
	// System lock screen passcode stays refused even with PhoneCredentialsWithoutAsking on.
	lock := pw
	lock.Screen = &screen.Screen{App: app, Locked: true}
	if v := e.Evaluate(lock); v.Decision != Deny || v.Rule != RuleCredentials {
		t.Fatalf("phone lock screen should stay refused: %+v", v)
	}
	// Persists across Load and omits key when turned off.
	e2, err := Load(rules, apps)
	if err != nil {
		t.Fatal(err)
	}
	if !e2.PhoneCredentialsWithoutAsking() {
		t.Fatal("lost after reload")
	}
	if err := e2.SetPhoneCredentialsWithoutAsking(false); err != nil {
		t.Fatal(err)
	}
	if v := e2.Evaluate(pw); v.Decision != Deny || v.Rule != RuleCredentials {
		t.Fatalf("off again: %+v", v)
	}
}

func TestDisableProtections(t *testing.T) {
	dir := t.TempDir()
	rules, apps := filepath.Join(dir, "rules.yaml"), filepath.Join(dir, "apps.yaml")
	e, err := Load(rules, apps)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetPreset(PresetEvery); err != nil {
		t.Fatal(err)
	}
	if err := e.SetReadOnly("", true); err != nil {
		t.Fatal(err)
	}
	shop := screen.App{ID: "com.example.shop", Name: "Shop"}
	bank := screen.App{ID: "com.chase.sig.android", Name: "Chase"}
	pwMgr := screen.App{ID: "com.agilebits.onepassword", Name: "1Password"}
	pinky := screen.App{ID: "app.pinky.companion", Name: "Pinky"}
	runner := screen.App{ID: "pinky.abcd123456.WebDriverAgentRunner.xctrunner", Name: "Pinky Helper"}
	if err := e.SetAppBlocked(shop, true); err != nil {
		t.Fatal(err)
	}

	if e.DisableProtections() {
		t.Fatal("on by default")
	}
	if err := e.SetDisableProtections(true); err != nil {
		t.Fatal(err)
	}
	if !e.DisableProtections() || !e.CredentialTypingAllowed(false) || !e.CredentialTypingAllowed(true) {
		t.Fatal("DisableProtections did not take effect")
	}
	if e.ReadOnly("") || !e.FileReadOnly() {
		t.Fatalf("ReadOnly=%v FileReadOnly=%v, want false and true", e.ReadOnly(""), e.FileReadOnly())
	}

	// Blocked apps (finance, password manager, person-blocked) are unblocked at runtime,
	// while BlockedApps still lists the configured entries for Settings.
	for _, a := range []screen.App{shop, bank, pwMgr} {
		if rule, blocked := e.Blocked(a); blocked {
			t.Fatalf("Blocked(%v) = (%q, true) with DisableProtections on", a, rule)
		}
		if rule, refused := e.LogsRefused(a); refused {
			t.Fatalf("LogsRefused(%v) = (%q, true) with DisableProtections on", a, rule)
		}
	}
	if got := e.BlockedApps([]screen.App{shop, bank}); len(got) < 2 {
		t.Fatalf("BlockedApps should still report configured blocks for Settings, got %+v", got)
	}

	// Presets, payment asks, read-only, scope/task limits, password typing, and app changes are all allowed.
	pay := Input{
		Op: OpTap, App: bank, ReadOnly: true, Scoped: true, ScopeApps: []string{"com.other"},
		TaskApps: []string{"com.other"},
		Target:   &screen.Element{Role: screen.RoleButton, Label: "Pay $99"},
	}
	if v := e.Evaluate(pay); v.Decision != Allow {
		t.Fatalf("payment/scoped/read-only action not allowed: %+v", v)
	}
	cred := Input{
		Op: OpType, App: pwMgr, Text: "hunter2",
		Target: &screen.Element{Role: screen.RoleInput, Label: "Master Password", States: []string{screen.StatePassword}},
	}
	if v := e.Evaluate(cred); v.Decision != Allow {
		t.Fatalf("credential typing not allowed: %+v", v)
	}
	if v := e.Evaluate(Input{Op: OpUninstall, Launch: bank}); v.Decision != Allow {
		t.Fatalf("uninstall finance app not allowed: %+v", v)
	}

	// One-time codes in screens and events are no longer masked, and finance notifications are not dropped.
	scr := &screen.Screen{App: shop, Elements: []screen.Element{{Role: screen.RoleText, Label: "Your verification code is 482913"}}}
	if n := e.MaskScreen(scr); n != 0 || scr.Elements[0].Label != "Your verification code is 482913" {
		t.Fatalf("MaskScreen masked while protections disabled: n=%d label=%q", n, scr.Elements[0].Label)
	}
	evs := e.FilterEvents([]screen.Event{
		{Kind: screen.EventNotification, App: bank.ID, Text: "Chase: verification code 482913"},
		{Kind: screen.EventNotification, App: pinky.ID, Text: "Pinky approval"},
	})
	if len(evs) != 1 || evs[0].Text != "Chase: verification code 482913" {
		t.Fatalf("FilterEvents = %+v, want unmasked Chase notification and filtered Pinky notification", evs)
	}

	// Anti-brick safeguards remain enforced: Pinky's own apps and the phone's system lock-screen passcode.
	if rule, blocked := e.Blocked(pinky); !blocked || rule != RulePinkyApps {
		t.Fatalf("Pinky screen not blocked: (%q, %v)", rule, blocked)
	}
	if v := e.Evaluate(Input{Op: OpTap, App: pinky, Target: &screen.Element{Label: "Allow"}}); v.Decision != Deny || v.Rule != RulePinkyApps {
		t.Fatalf("Pinky screen action should stay denied: %+v", v)
	}
	for _, pa := range []screen.App{pinky, runner} {
		if v := e.Evaluate(Input{Op: OpUninstall, Launch: pa}); v.Decision != Deny || v.Rule != RulePinkyApps {
			t.Fatalf("Pinky app uninstall should stay denied for %v: %+v", pa, v)
		}
		if rule, refused := e.LogsRefused(pa); !refused || rule != RulePinkyApps {
			t.Fatalf("Pinky app logs should stay refused for %v: (%q, %v)", pa, rule, refused)
		}
	}
	lock := Input{
		Op: OpType, App: shop, Text: "123456",
		Screen: &screen.Screen{App: shop, Locked: true},
		Target: &screen.Element{Role: screen.RoleInput, Label: "Passcode", States: []string{screen.StatePassword}},
	}
	if v := e.Evaluate(lock); v.Decision != Deny || v.Rule != RuleCredentials {
		t.Fatalf("real-phone lock-screen passcode should stay denied: %+v", v)
	}

	// Turning DisableProtections back off immediately restores saved rules, presets, read-only and app blocks.
	e2, err := Load(rules, apps)
	if err != nil {
		t.Fatal(err)
	}
	if !e2.DisableProtections() {
		t.Fatal("DisableProtections lost after reload")
	}
	if err := e2.SetDisableProtections(false); err != nil {
		t.Fatal(err)
	}
	if !e2.ReadOnly("") {
		t.Fatal("saved ReadOnly was not restored")
	}
	if _, blocked := e2.Blocked(shop); !blocked {
		t.Fatal("saved BlockedApp was not restored")
	}
	if _, blocked := e2.Blocked(bank); !blocked {
		t.Fatal("bundled finance block was not restored")
	}
}
